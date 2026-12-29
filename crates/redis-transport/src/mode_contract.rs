//! Pure ASKING sequencing rules, shared with the bounded Kani harness.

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
