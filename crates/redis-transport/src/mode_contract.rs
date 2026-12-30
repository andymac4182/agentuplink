//! Pure connection-mode rules, shared with the bounded Kani harness.

/// A fresh socket already speaks RESP2. With no protocol argument HELLO
/// only inspects that connection. An empty bulk string is still an argument.
pub(crate) fn hello_keeps_resp2(protocol: Option<&[u8]>) -> bool {
    matches!(protocol, None | Some([b'2']))
}

/// The typed ON/OFF value for a connection-scoped CLIENT setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientMode {
    /// Enable the setting on this connection.
    On,
    /// Disable the setting on this connection.
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientSetting {
    NoEvict(ClientMode),
    NoTouch(ClientMode),
    ImportSource(ClientMode),
    CapaRedirect,
}

/// Exact arguments following CLIENT. CAPA takes a capability, never a toggle.
pub(crate) const fn client_command(setting: ClientSetting) -> [&'static str; 2] {
    let (subcommand, mode) = match setting {
        ClientSetting::NoEvict(mode) => ("NO-EVICT", mode),
        ClientSetting::NoTouch(mode) => ("NO-TOUCH", mode),
        ClientSetting::ImportSource(mode) => ("IMPORT-SOURCE", mode),
        ClientSetting::CapaRedirect => return ["CAPA", "redirect"],
    };
    let state = match mode {
        ClientMode::On => "ON",
        ClientMode::Off => "OFF",
    };
    [subcommand, state]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskingPhase {
    Ready,
    WaitingForReply,
    ReadyForTarget,
    TargetInFlight,
    Complete,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskingEvent {
    SentAsking,
    AskingAccepted,
    StartTarget { commands: usize },
    TargetAnswered,
    Abort,
}

/// The only accepted ASKING target is one complete Redis command.
pub(crate) const fn asking_target_is_single(commands: usize) -> bool {
    commands == 1
}

/// Advances the one-shot ASKING exchange. Every invalid order is refused.
pub(crate) const fn advance_asking(phase: AskingPhase, event: AskingEvent) -> Option<AskingPhase> {
    match (phase, event) {
        (AskingPhase::Ready, AskingEvent::SentAsking) => Some(AskingPhase::WaitingForReply),
        (AskingPhase::WaitingForReply, AskingEvent::AskingAccepted) => {
            Some(AskingPhase::ReadyForTarget)
        }
        (AskingPhase::ReadyForTarget, AskingEvent::StartTarget { commands: 1 }) => {
            Some(AskingPhase::TargetInFlight)
        }
        (AskingPhase::TargetInFlight, AskingEvent::TargetAnswered) => Some(AskingPhase::Complete),
        (
            AskingPhase::Ready
            | AskingPhase::WaitingForReply
            | AskingPhase::ReadyForTarget
            | AskingPhase::TargetInFlight,
            AskingEvent::Abort,
        ) => Some(AskingPhase::Retired),
        _ => None,
    }
}

/// Snapshot policy for a Redis shutdown request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownSave {
    /// Use the server's configured persistence policy.
    ServerDefault,
    /// Request a final snapshot.
    Save,
    /// Skip the final snapshot.
    NoSave,
}

/// One administrative request on a dedicated, verified connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    /// Ask Redis to stop. The caller must check server state independently.
    Stop {
        /// Final snapshot policy.
        save: ShutdownSave,
        /// Do not wait for replicas to catch up.
        now: bool,
        /// Continue even when persistence would otherwise prevent shutdown.
        force: bool,
    },
    /// Cancel a pending shutdown on the server.
    Abort,
}

/// Evidence returned by a consumed shutdown connection.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// The socket closed after dispatch. This also happens on transport loss.
    Unconfirmed,
    /// Redis acknowledged an explicit ABORT with +OK.
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShutdownSignal {
    ClosedAfterDispatch,
    Ok,
    Other,
}

pub(crate) const fn shutdown_outcome(
    request: Shutdown,
    signal: ShutdownSignal,
) -> Option<ShutdownOutcome> {
    match (request, signal) {
        (Shutdown::Stop { .. }, ShutdownSignal::ClosedAfterDispatch) => {
            Some(ShutdownOutcome::Unconfirmed)
        }
        (Shutdown::Abort, ShutdownSignal::Ok) => Some(ShutdownOutcome::Aborted),
        _ => None,
    }
}
