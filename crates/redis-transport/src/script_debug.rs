//! Explicit caller-owned SCRIPT DEBUG sessions on verified RESP2 sockets.

pub(crate) mod state;

use std::fmt;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{
    error::{Error, Kind, Sent, Stage, Violation},
    modes::Exclusive,
    reply::{ReplyLimits, Value, Values},
    request::{Place, Request},
};

use state::{Event, State, transition};
pub use state::{ScriptDebugMode, ScriptDebugPersistence, ScriptDebugPhase};

const END_SESSION: &[u8] = b"<endsession>";

/// Bounds each debugger command, the number of commands, and all replies in a
/// single Lua debugging session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptDebugConfig {
    /// Maximum RESP2 command bytes for EVAL/EVALSHA and each LDB command.
    pub max_command_bytes: usize,
    /// Maximum number of caller-supplied LDB commands.
    pub max_commands: usize,
    /// Maximum number of top-level debugger frames, including the final EVAL reply.
    pub max_reply_frames: usize,
    /// Maximum total wire bytes read for all debugger and EVAL replies.
    pub max_reply_bytes: usize,
    /// RESP2 byte, line, depth and value limits for each individual frame.
    pub reply: ReplyLimits,
}

impl Default for ScriptDebugConfig {
    fn default() -> Self {
        Self {
            max_command_bytes: 16 * 1024,
            max_commands: 1024,
            max_reply_frames: 4096,
            max_reply_bytes: 8 * 1024 * 1024,
            reply: ReplyLimits {
                bytes: 1024 * 1024,
                line: 64 * 1024,
                depth: 16,
                values: 64 * 1024,
            },
        }
    }
}

impl ScriptDebugConfig {
    fn valid(self) -> bool {
        self.max_command_bytes > 0
            && self.max_commands > 0
            && self.max_reply_frames > 0
            && self.max_reply_bytes > 0
            && self.reply.bytes > 0
            && self.reply.line > 0
            && self.reply.depth > 0
            && self.reply.values > 0
    }
}

/// The visible state of a SCRIPT DEBUG exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptDebugStatus {
    /// No debug mode is enabled on this connection.
    Disabled,
    /// Redis has not yet answered the explicit SCRIPT DEBUG setting command.
    Setting(ScriptDebugMode),
    /// Redis acknowledged a debug mode and is waiting for EVAL/EVALSHA.
    Enabled(ScriptDebugMode),
    /// The caller can read the next bounded debugger frame.
    AwaitingOutput(ScriptDebugMode),
    /// Redis is paused for the next caller-supplied LDB command.
    AwaitingCommand(ScriptDebugMode),
    /// Redis sent `<endsession>`; the final EVAL reply is still required.
    AwaitingFinalReply(ScriptDebugMode),
    /// The debugger marker and distinct final EVAL reply were read.
    Complete(ScriptDebugMode),
    /// Redis rejected EVAL before entering the interactive debugger.
    Rejected(ScriptDebugMode),
    /// The socket or terminal reply was lost; the mode and uncertain phase remain visible.
    Uncertain {
        mode: ScriptDebugMode,
        phase: ScriptDebugPhase,
    },
}

/// The phase attached to an error from the interactive exchange.
#[derive(Debug)]
pub struct ScriptDebugError {
    mode: Option<ScriptDebugMode>,
    phase: ScriptDebugPhase,
    error: Error,
}

impl ScriptDebugError {
    fn new(mode: Option<ScriptDebugMode>, phase: ScriptDebugPhase, error: Error) -> Self {
        Self { mode, phase, error }
    }

    /// The explicit mode whose semantics still apply to this result.
    #[must_use]
    pub fn mode(&self) -> Option<ScriptDebugMode> {
        self.mode
    }

    /// Forked rollback versus synchronous retained writes, when a mode was selected.
    #[must_use]
    pub fn persistence(&self) -> Option<ScriptDebugPersistence> {
        self.mode.and_then(ScriptDebugMode::persistence)
    }

    /// The incomplete part of the debugger exchange.
    #[must_use]
    pub fn phase(&self) -> ScriptDebugPhase {
        self.phase
    }

    /// The transport error, including whether dispatch was absent or uncertain.
    #[must_use]
    pub fn error(&self) -> &Error {
        &self.error
    }
}

impl fmt::Display for ScriptDebugError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Lua debug {:?} phase failed: {}",
            self.phase, self.error
        )
    }
}

impl std::error::Error for ScriptDebugError {}

/// One bounded array of simple-string messages from Redis's Lua debugger.
pub struct ScriptDebugFrame {
    wire: Vec<u8>,
}

impl ScriptDebugFrame {
    /// The debugger's messages, borrowed from this frame.
    #[must_use]
    pub fn messages(&self) -> Values<'_> {
        match Values::new(&self.wire, 1).next() {
            Some(Value::Array(values)) => values,
            _ => Values::new(&[], 0),
        }
    }

    /// Full RESP2 frame size, including array and string framing.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.wire.len()
    }
}

impl fmt::Debug for ScriptDebugFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScriptDebugFrame")
            .field("wire_len", &self.wire.len())
            .finish()
    }
}

/// The distinct final reply returned by EVAL/EVALSHA after `<endsession>`.
pub struct ScriptDebugReply {
    wire: Vec<u8>,
}

impl ScriptDebugReply {
    /// Redis's final EVAL/EVALSHA result, borrowed from its bounded frame.
    #[must_use]
    pub fn value(&self) -> Value<'_> {
        Values::new(&self.wire, 1).next().unwrap_or(Value::Null)
    }

    /// Full RESP2 reply size, including framing.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.wire.len()
    }
}

impl fmt::Debug for ScriptDebugReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScriptDebugReply")
            .field("wire_len", &self.wire.len())
            .finish()
    }
}

/// One debugger frame or a terminal EVAL result.
#[derive(Debug)]
pub enum ScriptDebugEvent {
    /// Bounded simple-string messages; send one LDB command to continue.
    Logs(ScriptDebugFrame),
    /// `<endsession>` was followed by the separate complete EVAL/EVALSHA reply.
    Finished {
        mode: ScriptDebugMode,
        /// The final debugger array, including any messages before the marker.
        terminal: ScriptDebugFrame,
        reply: ScriptDebugReply,
    },
    /// Redis rejected EVAL before an interactive session could start.
    Rejected {
        mode: ScriptDebugMode,
        reply: ScriptDebugReply,
    },
}

/// One explicitly selected, caller-driven Lua debugger session.
///
/// Dropping an active session retires its verified socket. It never reconnects,
/// retries EVAL, or replays an LDB command.
pub struct ScriptDebugSession<'a, S, I> {
    exclusive: &'a mut Exclusive<S, I>,
    mode: ScriptDebugMode,
    config: ScriptDebugConfig,
    commands: usize,
    frames: usize,
    reply_bytes: usize,
}

impl<S, I> ScriptDebugSession<'_, S, I> {
    /// The mode and data persistence behavior chosen before EVAL.
    #[must_use]
    pub fn mode(&self) -> ScriptDebugMode {
        self.mode
    }

    /// The current exchange phase, including terminal uncertainty after a canceled future.
    #[must_use]
    pub fn status(&self) -> ScriptDebugStatus {
        self.exclusive.script_debug_status()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, I> ScriptDebugSession<'_, S, I> {
    /// Pull one bounded debugger array. After a nonterminal array, send one LDB
    /// command with [`Self::command`]. The exact `<endsession>` marker causes
    /// this method to read the separate final EVAL reply before returning.
    pub async fn next(&mut self, deadline: Instant) -> Result<ScriptDebugEvent, ScriptDebugError> {
        if !matches!(self.exclusive.script_debug, State::AwaitingOutput(mode) if mode == self.mode)
        {
            return Err(self.refused(
                ScriptDebugPhase::Logs,
                "the Lua debugger is not waiting for output",
            ));
        }
        if self.frames >= self.config.max_reply_frames {
            return Err(self.fail(
                ScriptDebugPhase::Logs,
                Error::new(Kind::TooLarge, Stage::Reply, Sent::Unknown),
            ));
        }
        if deadline <= Instant::now() {
            return Err(self.fail(
                ScriptDebugPhase::Logs,
                Error::new(Kind::TimedOut, Stage::Reply, Sent::Unknown),
            ));
        }
        let Some(reading) = transition(self.exclusive.script_debug, Event::BeginRead) else {
            return Err(self.refused(ScriptDebugPhase::Logs, "the Lua debugger state is invalid"));
        };
        self.exclusive.script_debug = reading;
        let Some(mut line) = self.exclusive.line.take() else {
            return Err(self.fail(
                ScriptDebugPhase::Logs,
                Error::new(Kind::Closed, Stage::Reply, Sent::Unknown),
            ));
        };
        let Some(remaining) = self.config.max_reply_bytes.checked_sub(self.reply_bytes) else {
            return Err(self.fail(
                ScriptDebugPhase::Logs,
                Error::new(Kind::TooLarge, Stage::Reply, Sent::Unknown),
            ));
        };
        if remaining == 0 {
            return Err(self.fail(
                ScriptDebugPhase::Logs,
                Error::new(Kind::TooLarge, Stage::Reply, Sent::Unknown),
            ));
        }
        line.limit(ReplyLimits {
            bytes: self.config.reply.bytes.min(remaining),
            ..self.config.reply
        });
        let frame = match line.read_stream_reply(deadline).await {
            Ok(frame) => frame,
            Err(error) => return Err(self.fail(ScriptDebugPhase::Logs, error)),
        };
        self.frames += 1;
        self.reply_bytes += frame.len();

        match inspect_frame(&frame) {
            Ok(FrameKind::Rejected) if self.commands == 0 && self.frames == 1 => {
                if transition(self.exclusive.script_debug, Event::EvalRejected).is_none() {
                    return Err(self.fail(ScriptDebugPhase::Logs, protocol_error()));
                }
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::EvalRejected)
                        .expect("checked Lua debug rejection transition");
                line.restore_limit();
                self.exclusive.line = Some(line);
                Ok(ScriptDebugEvent::Rejected {
                    mode: self.mode,
                    reply: ScriptDebugReply { wire: frame },
                })
            }
            Ok(FrameKind::Rejected) => Err(self.fail(ScriptDebugPhase::Logs, protocol_error())),
            Ok(FrameKind::EndSession) => {
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::EndMarkerRead)
                        .expect("end marker follows a complete debugger array");
                if self.frames >= self.config.max_reply_frames
                    || self.reply_bytes >= self.config.max_reply_bytes
                {
                    return Err(self.fail(
                        ScriptDebugPhase::FinalReply,
                        Error::new(Kind::TooLarge, Stage::Reply, Sent::Unknown),
                    ));
                }
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::BeginFinalReply)
                        .expect("end marker requires a separate final EVAL reply");
                let remaining = self.config.max_reply_bytes - self.reply_bytes;
                line.limit(ReplyLimits {
                    bytes: self.config.reply.bytes.min(remaining),
                    ..self.config.reply
                });
                let reply = match line.read_stream_reply(deadline).await {
                    Ok(reply) => reply,
                    Err(error) => return Err(self.fail(ScriptDebugPhase::FinalReply, error)),
                };
                self.frames += 1;
                self.reply_bytes += reply.len();
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::FinalReplyRead)
                        .expect("one complete reply follows the end marker");
                // Redis closes the socket after both forked and synchronous
                // debugger sessions. Return the confirmed reply and retire it.
                Ok(ScriptDebugEvent::Finished {
                    mode: self.mode,
                    terminal: ScriptDebugFrame { wire: frame },
                    reply: ScriptDebugReply { wire: reply },
                })
            }
            Ok(FrameKind::Logs) => {
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::LogsRead)
                        .expect("a nonterminal debugger array waits for one command");
                self.exclusive.line = Some(line);
                Ok(ScriptDebugEvent::Logs(ScriptDebugFrame { wire: frame }))
            }
            Err(violation) => Err(self.fail(
                ScriptDebugPhase::Logs,
                Error::new(Kind::Protocol(violation), Stage::Reply, Sent::Unknown),
            )),
        }
    }

    /// Send exactly one bounded LDB command after a debugger output frame.
    /// The caller explicitly chooses each command; the transport does not
    /// interpret or replay it.
    pub async fn command(
        &mut self,
        mut request: Request,
        deadline: Instant,
    ) -> Result<(), ScriptDebugError> {
        if !matches!(self.exclusive.script_debug, State::AwaitingCommand(mode) if mode == self.mode)
        {
            return Err(self.refused(
                ScriptDebugPhase::Command,
                "the Lua debugger is not waiting for a command",
            ));
        }
        if self.commands >= self.config.max_commands {
            return Err(self.fail(
                ScriptDebugPhase::Command,
                Error::new(Kind::TooLarge, Stage::Reply, Sent::Unknown),
            ));
        }
        if request.command_count() != 1 || request.encoded_len() > self.config.max_command_bytes {
            return Err(self.refused(
                ScriptDebugPhase::Command,
                "a Lua debugger command must be one bounded request",
            ));
        }
        if deadline <= Instant::now() {
            return Err(self.refused(
                ScriptDebugPhase::Command,
                "the Lua debugger command deadline has passed",
            ));
        }
        let Some(writing) = transition(self.exclusive.script_debug, Event::BeginCommand) else {
            return Err(self.refused(
                ScriptDebugPhase::Command,
                "the Lua debugger state is invalid",
            ));
        };
        self.exclusive.script_debug = writing;
        let Some(mut line) = self.exclusive.line.take() else {
            return Err(self.fail(
                ScriptDebugPhase::Command,
                Error::new(Kind::Closed, Stage::Reply, Sent::Unknown),
            ));
        };
        match line
            .write_debug_command(request, self.config.max_command_bytes, false, deadline)
            .await
        {
            Ok(()) => {
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::CommandWritten)
                        .expect("one LDB command returns to output reading");
                self.commands += 1;
                self.exclusive.line = Some(line);
                Ok(())
            }
            Err(error) if retryable_unsent(&error) => {
                self.exclusive.script_debug =
                    transition(self.exclusive.script_debug, Event::CommandUnsent)
                        .expect("an unsent LDB command keeps the waiting session");
                self.exclusive.line = Some(line);
                Err(ScriptDebugError::new(
                    Some(self.mode),
                    ScriptDebugPhase::Command,
                    error,
                ))
            }
            Err(error) => Err(self.fail(ScriptDebugPhase::Command, error)),
        }
    }

    fn refused(&self, phase: ScriptDebugPhase, reason: &'static str) -> ScriptDebugError {
        ScriptDebugError::new(
            Some(self.mode),
            phase,
            Error::unsent(Kind::Refused(reason), Stage::Check),
        )
    }

    fn fail(&mut self, phase: ScriptDebugPhase, error: Error) -> ScriptDebugError {
        if let Some(uncertain) = transition(self.exclusive.script_debug, Event::Failed) {
            self.exclusive.script_debug = uncertain;
        }
        self.exclusive.line = None;
        ScriptDebugError::new(Some(self.mode), phase, error)
    }
}

impl<S, I> Drop for ScriptDebugSession<'_, S, I> {
    fn drop(&mut self) {
        if matches!(
            self.exclusive.script_debug,
            State::Complete(_) | State::Rejected(_) | State::Uncertain { .. }
        ) {
            return;
        }
        let event = if self.exclusive.line.is_some() {
            Event::Abandoned
        } else {
            Event::Failed
        };
        if let Some(state) = transition(self.exclusive.script_debug, event) {
            self.exclusive.script_debug = state;
        }
        self.exclusive.line = None;
    }
}

impl<S, I> Exclusive<S, I> {
    /// The observable state of this connection's caller-owned debug mode.
    #[must_use]
    pub fn script_debug_status(&self) -> ScriptDebugStatus {
        status(self.script_debug, self.line.is_some())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, I> Exclusive<S, I> {
    /// Explicitly enable or disable Redis's per-connection Lua debugger mode.
    /// Only the exact RESP2 `+OK` acknowledgement changes the recorded mode.
    /// A complete Redis error leaves the prior mode and socket available;
    /// cancellation, a lost reply or an unexpected acknowledgement retires it.
    pub async fn script_debug(
        &mut self,
        mode: ScriptDebugMode,
        deadline: Instant,
    ) -> Result<(), Error> {
        if !matches!(
            self.script_debug,
            State::Disabled | State::Enabled(_) | State::Rejected(_)
        ) {
            return Err(Error::unsent(
                Kind::Refused("the Lua debugger session is already terminal"),
                Stage::Check,
            ));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let Some(setting) = transition(self.script_debug, Event::Set(mode)) else {
            return Err(Error::unsent(
                Kind::Refused("the Lua debugger mode transition is invalid"),
                Stage::Check,
            ));
        };
        self.script_debug = setting;
        let Some(mut line) = self.line.take() else {
            if let Some(uncertain) = transition(self.script_debug, Event::Failed) {
                self.script_debug = uncertain;
            }
            return Err(Error::unsent(Kind::Closed, Stage::Check));
        };
        let mode_word = match mode {
            ScriptDebugMode::Yes => "YES",
            ScriptDebugMode::Sync => "SYNC",
            ScriptDebugMode::No => "NO",
        };
        match line
            .run(
                Request::new("SCRIPT").arg("DEBUG").arg(mode_word),
                Place::Refused,
                deadline,
                Stage::Reply,
            )
            .await
        {
            Ok(reply) if matches!(reply.value(), Value::Status(b"OK")) => {
                self.script_debug = transition(self.script_debug, Event::SetAcknowledged)
                    .expect("an exact +OK acknowledges SCRIPT DEBUG");
                self.line = Some(line);
                Ok(())
            }
            Ok(_) => {
                if let Some(uncertain) = transition(self.script_debug, Event::Failed) {
                    self.script_debug = uncertain;
                }
                Err(protocol_error())
            }
            Err(error) if error.sent() == Sent::Answered => {
                self.script_debug = transition(self.script_debug, Event::SetRejected)
                    .expect("a complete Redis error leaves the previous debug mode");
                self.line = Some(line);
                Err(error)
            }
            Err(error) if retryable_unsent(&error) => {
                self.script_debug = transition(self.script_debug, Event::SetRejected)
                    .expect("an unsent setting command leaves the previous debug mode");
                self.line = Some(line);
                Err(error)
            }
            Err(error) => {
                if let Some(uncertain) = transition(self.script_debug, Event::Failed) {
                    self.script_debug = uncertain;
                }
                Err(error)
            }
        }
    }

    /// Start exactly one Lua evaluation debugger exchange after an acknowledged
    /// explicit YES or SYNC setting. The same verified socket is used, and its
    /// mode is preserved in errors even if the terminal reply is lost. Redis
    /// 8.10.3 debugs EVAL and EVAL_RO and returns an error for the digest forms.
    pub async fn eval_debug(
        &mut self,
        mut request: Request,
        config: ScriptDebugConfig,
        deadline: Instant,
    ) -> Result<ScriptDebugSession<'_, S, I>, ScriptDebugError> {
        let Some(mode @ (ScriptDebugMode::Yes | ScriptDebugMode::Sync)) = self.script_debug.mode()
        else {
            return Err(ScriptDebugError::new(
                self.script_debug.mode(),
                ScriptDebugPhase::Eval,
                Error::unsent(
                    Kind::Refused("SCRIPT DEBUG YES or SYNC must be acknowledged first"),
                    Stage::Check,
                ),
            ));
        };
        if !matches!(self.script_debug, State::Enabled(_)) {
            return Err(ScriptDebugError::new(
                Some(mode),
                ScriptDebugPhase::Eval,
                Error::unsent(
                    Kind::Refused("the Lua debugger is not ready for EVAL"),
                    Stage::Check,
                ),
            ));
        }
        if !config.valid() {
            return Err(ScriptDebugError::new(
                Some(mode),
                ScriptDebugPhase::Eval,
                Error::unsent(
                    Kind::Refused("the Lua debugger limits are invalid"),
                    Stage::Check,
                ),
            ));
        }
        if request.command_count() != 1 || request.encoded_len() > config.max_command_bytes {
            return Err(ScriptDebugError::new(
                Some(mode),
                ScriptDebugPhase::Eval,
                Error::unsent(
                    Kind::Refused("debug evaluation requires one bounded Lua evaluation command"),
                    Stage::Check,
                ),
            ));
        }
        if deadline <= Instant::now() {
            return Err(ScriptDebugError::new(
                Some(mode),
                ScriptDebugPhase::Eval,
                Error::unsent(Kind::TimedOut, Stage::Reply),
            ));
        }
        let Some(writing) = transition(self.script_debug, Event::BeginEval) else {
            return Err(ScriptDebugError::new(
                Some(mode),
                ScriptDebugPhase::Eval,
                Error::unsent(Kind::Closed, Stage::Check),
            ));
        };
        self.script_debug = writing;
        let Some(mut line) = self.line.take() else {
            if let Some(uncertain) = transition(self.script_debug, Event::Failed) {
                self.script_debug = uncertain;
            }
            return Err(ScriptDebugError::new(
                Some(mode),
                ScriptDebugPhase::Eval,
                Error::unsent(Kind::Closed, Stage::Check),
            ));
        };
        match line
            .write_debug_command(request, config.max_command_bytes, true, deadline)
            .await
        {
            Ok(()) => {
                self.script_debug = transition(self.script_debug, Event::EvalWritten)
                    .expect("one EVAL starts debugger output reading");
                self.line = Some(line);
                Ok(ScriptDebugSession {
                    exclusive: self,
                    mode,
                    config,
                    commands: 0,
                    frames: 0,
                    reply_bytes: 0,
                })
            }
            Err(error) if retryable_unsent(&error) => {
                self.script_debug = transition(self.script_debug, Event::EvalUnsent)
                    .expect("an unsent EVAL leaves the acknowledged mode ready");
                self.line = Some(line);
                Err(ScriptDebugError::new(
                    Some(mode),
                    ScriptDebugPhase::Eval,
                    error,
                ))
            }
            Err(error) => {
                if let Some(uncertain) = transition(self.script_debug, Event::Failed) {
                    self.script_debug = uncertain;
                }
                Err(ScriptDebugError::new(
                    Some(mode),
                    ScriptDebugPhase::Eval,
                    error,
                ))
            }
        }
    }
}

#[derive(Clone, Copy)]
enum FrameKind {
    Logs,
    EndSession,
    Rejected,
}

fn inspect_frame(wire: &[u8]) -> Result<FrameKind, Violation> {
    match Values::new(wire, 1).next() {
        Some(Value::Error(_)) => Ok(FrameKind::Rejected),
        Some(Value::Array(mut messages)) => {
            let mut end_seen = false;
            for message in &mut messages {
                match message {
                    Value::Status(text) if text == END_SESSION && !end_seen => end_seen = true,
                    Value::Status(_) if !end_seen => {}
                    _ => return Err(Violation::Framing),
                }
            }
            Ok(if end_seen {
                FrameKind::EndSession
            } else {
                FrameKind::Logs
            })
        }
        _ => Err(Violation::Framing),
    }
}

fn status(state: State, line_available: bool) -> ScriptDebugStatus {
    match state {
        State::Disabled => ScriptDebugStatus::Disabled,
        State::Setting { mode, .. } => uncertain_if_closed(
            line_available,
            mode,
            ScriptDebugPhase::Setting,
            ScriptDebugStatus::Setting(mode),
        ),
        State::Enabled(mode) => uncertain_if_closed(
            line_available,
            mode,
            ScriptDebugPhase::Eval,
            ScriptDebugStatus::Enabled(mode),
        ),
        State::AwaitingOutput(mode) => uncertain_if_closed(
            line_available,
            mode,
            ScriptDebugPhase::Logs,
            ScriptDebugStatus::AwaitingOutput(mode),
        ),
        State::AwaitingCommand(mode) => uncertain_if_closed(
            line_available,
            mode,
            ScriptDebugPhase::Command,
            ScriptDebugStatus::AwaitingCommand(mode),
        ),
        State::AwaitingFinalReply(mode) => uncertain_if_closed(
            line_available,
            mode,
            ScriptDebugPhase::FinalReply,
            ScriptDebugStatus::AwaitingFinalReply(mode),
        ),
        State::Complete(mode) => ScriptDebugStatus::Complete(mode),
        State::Rejected(mode) => ScriptDebugStatus::Rejected(mode),
        State::Uncertain { mode, phase } => ScriptDebugStatus::Uncertain { mode, phase },
        State::WritingEval(mode) => ScriptDebugStatus::Uncertain {
            mode,
            phase: ScriptDebugPhase::Eval,
        },
        State::ReadingOutput(mode) => ScriptDebugStatus::Uncertain {
            mode,
            phase: ScriptDebugPhase::Logs,
        },
        State::WritingCommand(mode) => ScriptDebugStatus::Uncertain {
            mode,
            phase: ScriptDebugPhase::Command,
        },
        State::ReadingFinalReply(mode) => ScriptDebugStatus::Uncertain {
            mode,
            phase: ScriptDebugPhase::FinalReply,
        },
    }
}

fn uncertain_if_closed(
    line_available: bool,
    mode: ScriptDebugMode,
    phase: ScriptDebugPhase,
    open: ScriptDebugStatus,
) -> ScriptDebugStatus {
    if line_available {
        open
    } else {
        ScriptDebugStatus::Uncertain { mode, phase }
    }
}

fn retryable_unsent(error: &Error) -> bool {
    error.sent() == Sent::No
        && matches!(
            error.kind(),
            Kind::TimedOut | Kind::TooLarge | Kind::Refused(_)
        )
}

fn protocol_error() -> Error {
    Error::new(
        Kind::Protocol(Violation::Framing),
        Stage::Reply,
        Sent::Unknown,
    )
}
