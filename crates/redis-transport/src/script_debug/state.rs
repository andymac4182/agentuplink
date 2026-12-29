//! Caller-owned SCRIPT DEBUG transitions shared with the formal harness.

/// Redis's per-connection Lua debugging setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptDebugMode {
    /// Fork a child for debugging. Data changes are discarded when it ends.
    Yes,
    /// Debug in the server process. Data changes are retained.
    Sync,
    /// Disable debugging for later scripts on this connection.
    No,
}

/// How Redis treats data changes made by the debugged script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptDebugPersistence {
    /// `SCRIPT DEBUG YES` runs in a fork and rolls its data changes back.
    ForkedRollback,
    /// `SCRIPT DEBUG SYNC` blocks Redis and retains data changes.
    SynchronousRetained,
}

impl ScriptDebugMode {
    /// The data-change behavior Redis documents for this mode.
    #[must_use]
    pub const fn persistence(self) -> Option<ScriptDebugPersistence> {
        match self {
            Self::Yes => Some(ScriptDebugPersistence::ForkedRollback),
            Self::Sync => Some(ScriptDebugPersistence::SynchronousRetained),
            Self::No => None,
        }
    }
}

/// The operation boundary at which an interrupted exchange became uncertain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptDebugPhase {
    /// Redis may or may not have accepted SCRIPT DEBUG.
    Setting,
    /// EVAL may have started without its debugger stream being read.
    Eval,
    /// Debug output or the end marker may have been lost.
    Logs,
    /// A debugger command may have reached Redis.
    Command,
    /// The end marker arrived but the distinct EVAL reply was not confirmed.
    FinalReply,
    /// The caller dropped an active session.
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Previous {
    Disabled,
    Enabled(ScriptDebugMode),
    Rejected(ScriptDebugMode),
}

/// Owned phase of the exclusive Lua debugger exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Disabled,
    Setting {
        mode: ScriptDebugMode,
        previous: Previous,
    },
    Enabled(ScriptDebugMode),
    WritingEval(ScriptDebugMode),
    AwaitingOutput(ScriptDebugMode),
    ReadingOutput(ScriptDebugMode),
    AwaitingCommand(ScriptDebugMode),
    WritingCommand(ScriptDebugMode),
    AwaitingFinalReply(ScriptDebugMode),
    ReadingFinalReply(ScriptDebugMode),
    Complete(ScriptDebugMode),
    Rejected(ScriptDebugMode),
    Uncertain {
        mode: ScriptDebugMode,
        phase: ScriptDebugPhase,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Set(ScriptDebugMode),
    SetAcknowledged,
    SetRejected,
    BeginEval,
    EvalWritten,
    EvalUnsent,
    BeginRead,
    LogsRead,
    EndMarkerRead,
    EvalRejected,
    BeginCommand,
    CommandWritten,
    CommandUnsent,
    BeginFinalReply,
    FinalReplyRead,
    Failed,
    Abandoned,
}

impl State {
    pub(crate) const fn mode(self) -> Option<ScriptDebugMode> {
        match self {
            Self::Disabled => None,
            Self::Setting { mode, .. }
            | Self::Enabled(mode)
            | Self::WritingEval(mode)
            | Self::AwaitingOutput(mode)
            | Self::ReadingOutput(mode)
            | Self::AwaitingCommand(mode)
            | Self::WritingCommand(mode)
            | Self::AwaitingFinalReply(mode)
            | Self::ReadingFinalReply(mode)
            | Self::Complete(mode)
            | Self::Rejected(mode)
            | Self::Uncertain { mode, .. } => Some(mode),
        }
    }
}

/// Advance only through Redis's one-session ordering. Failure preserves the
/// selected YES/SYNC mode and the exchange phase in the terminal state.
#[must_use]
pub(crate) fn transition(state: State, event: Event) -> Option<State> {
    match (state, event) {
        (State::Disabled, Event::Set(mode)) => Some(State::Setting {
            mode,
            previous: Previous::Disabled,
        }),
        (State::Enabled(previous), Event::Set(mode)) => Some(State::Setting {
            mode,
            previous: Previous::Enabled(previous),
        }),
        (State::Rejected(previous), Event::Set(mode)) => Some(State::Setting {
            mode,
            previous: Previous::Rejected(previous),
        }),
        (State::Setting { mode, .. }, Event::SetAcknowledged) => match mode {
            ScriptDebugMode::Yes | ScriptDebugMode::Sync => Some(State::Enabled(mode)),
            ScriptDebugMode::No => Some(State::Disabled),
        },
        (State::Setting { previous, .. }, Event::SetRejected) => match previous {
            Previous::Disabled => Some(State::Disabled),
            Previous::Enabled(mode) => Some(State::Enabled(mode)),
            Previous::Rejected(mode) => Some(State::Rejected(mode)),
        },
        (
            State::Enabled(mode @ (ScriptDebugMode::Yes | ScriptDebugMode::Sync)),
            Event::BeginEval,
        ) => Some(State::WritingEval(mode)),
        (State::WritingEval(mode), Event::EvalWritten) => Some(State::AwaitingOutput(mode)),
        (State::WritingEval(mode), Event::EvalUnsent) => Some(State::Enabled(mode)),
        (State::AwaitingOutput(mode), Event::BeginRead) => Some(State::ReadingOutput(mode)),
        (State::ReadingOutput(mode), Event::LogsRead) => Some(State::AwaitingCommand(mode)),
        (State::ReadingOutput(mode), Event::EndMarkerRead) => Some(State::AwaitingFinalReply(mode)),
        (State::ReadingOutput(mode), Event::EvalRejected) => Some(State::Rejected(mode)),
        (State::AwaitingCommand(mode), Event::BeginCommand) => Some(State::WritingCommand(mode)),
        (State::WritingCommand(mode), Event::CommandWritten) => Some(State::AwaitingOutput(mode)),
        (State::WritingCommand(mode), Event::CommandUnsent) => Some(State::AwaitingCommand(mode)),
        (State::AwaitingFinalReply(mode), Event::BeginFinalReply) => {
            Some(State::ReadingFinalReply(mode))
        }
        (State::ReadingFinalReply(mode), Event::FinalReplyRead) => Some(State::Complete(mode)),
        (active, Event::Failed) => active
            .mode()
            .and_then(|mode| active_phase(active).map(|phase| State::Uncertain { mode, phase })),
        (
            State::Setting { mode, .. }
            | State::Enabled(mode)
            | State::WritingEval(mode)
            | State::AwaitingOutput(mode)
            | State::ReadingOutput(mode)
            | State::AwaitingCommand(mode)
            | State::WritingCommand(mode)
            | State::AwaitingFinalReply(mode)
            | State::ReadingFinalReply(mode),
            Event::Abandoned,
        ) => Some(State::Uncertain {
            mode,
            phase: ScriptDebugPhase::Abandoned,
        }),
        _ => None,
    }
}

const fn active_phase(state: State) -> Option<ScriptDebugPhase> {
    match state {
        State::Setting { .. } => Some(ScriptDebugPhase::Setting),
        State::WritingEval(_) => Some(ScriptDebugPhase::Eval),
        State::AwaitingOutput(_) | State::ReadingOutput(_) => Some(ScriptDebugPhase::Logs),
        State::AwaitingCommand(_) | State::WritingCommand(_) => Some(ScriptDebugPhase::Command),
        State::AwaitingFinalReply(_) | State::ReadingFinalReply(_) => {
            Some(ScriptDebugPhase::FinalReply)
        }
        State::Disabled | State::Enabled(_) | State::Complete(_) | State::Rejected(_) => None,
        State::Uncertain { phase, .. } => Some(phase),
    }
}

#[cfg(test)]
mod tests {
    use super::{Event, ScriptDebugMode as Mode, ScriptDebugPhase as Phase, State, transition};

    #[test]
    fn yes_and_sync_reach_different_terminal_persistence() {
        assert_eq!(
            Mode::Yes.persistence(),
            Some(super::ScriptDebugPersistence::ForkedRollback)
        );
        assert_eq!(
            Mode::Sync.persistence(),
            Some(super::ScriptDebugPersistence::SynchronousRetained)
        );
        assert_eq!(Mode::No.persistence(), None);
    }

    #[test]
    fn end_marker_requires_a_started_eval_and_a_separate_final_reply() {
        assert_eq!(transition(State::Disabled, Event::BeginEval), None);
        let enabled = transition(State::Disabled, Event::Set(Mode::Sync)).unwrap();
        let enabled = transition(enabled, Event::SetAcknowledged).unwrap();
        let writing = transition(enabled, Event::BeginEval).unwrap();
        let output = transition(writing, Event::EvalWritten).unwrap();
        let reading = transition(output, Event::BeginRead).unwrap();
        let final_reply = transition(reading, Event::EndMarkerRead).unwrap();
        assert_eq!(transition(final_reply, Event::FinalReplyRead), None);
        let reading_final = transition(final_reply, Event::BeginFinalReply).unwrap();
        assert_eq!(
            transition(reading_final, Event::FinalReplyRead),
            Some(State::Complete(Mode::Sync))
        );
    }

    #[test]
    fn refused_mode_change_preserves_the_rejected_session() {
        let rejected = State::Rejected(Mode::Yes);
        let setting = transition(rejected, Event::Set(Mode::No)).unwrap();
        assert_eq!(transition(setting, Event::SetRejected), Some(rejected));
        assert_eq!(transition(rejected, Event::BeginEval), None);
    }

    #[test]
    fn lost_reply_and_abandonment_keep_the_selected_mode() {
        let reading = State::ReadingFinalReply(Mode::Yes);
        assert_eq!(
            transition(reading, Event::Failed),
            Some(State::Uncertain {
                mode: Mode::Yes,
                phase: Phase::FinalReply
            })
        );
        assert_eq!(
            transition(State::AwaitingCommand(Mode::Sync), Event::Abandoned),
            Some(State::Uncertain {
                mode: Mode::Sync,
                phase: Phase::Abandoned
            })
        );
    }
}
