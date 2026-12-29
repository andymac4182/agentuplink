//! Payload-free lifecycle refusal types shared by ACP state machines.

/// The rule that refused an operation.
///
/// A test asserts the rule, not the fact that an error occurred: "refused"
/// means refused *for the stated reason*.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum LifecycleRule {
    /// A ninth session on one connection.
    SessionLimit,
    /// A seventeenth outstanding request in one direction.
    PendingLimit,
    /// The same id is already outstanding in this scope. Raised **before
    /// dispatch**, so nothing was sent twice.
    DuplicatePendingId,
    /// No such outstanding request: never registered, or already resolved.
    /// A duplicate or late response lands here.
    UnknownRequestId,
    /// An answer to a permission request that was cancelled before the answer
    /// came. ACP tells a client to answer every request that is outstanding
    /// when it sends `session/cancel`, so this one is not a mistake: it is
    /// taken and changes nothing. Only the first such answer lands here.
    PermissionAlreadyCancelled,
    /// A response whose shape does not match what was outstanding (a
    /// permission answer to a prompt, say).
    CallbackKindMismatch,
    /// A permission response naming an `optionId` the agent did not offer.
    ///
    /// `docs/acp.md`: "Validate the response against the outstanding callback,
    /// principal, session, direction, and **offered option**."  A host that
    /// answers with an option nobody offered has not answered the question
    /// that was asked, and letting it through would let a host invent
    /// decisions the agent has no branch for.
    OptionNotOffered,
    /// A second session with an identifier already in use.
    DuplicateSession,
    /// No such session on this connection.
    UnknownSession,
    /// A prompt while one is already active on that session.
    PromptAlreadyActive,
    /// A prompt before the session's subscriber is ready, or after it closed.
    SessionNotReady,
    /// An operation that the child lifecycle's current state forbids.
    LifecycleTransition,
    /// The connection is not `Ready`: admission has stopped.
    ConnectionNotReady,
}

impl LifecycleRule {
    /// A stable, payload-free code for diagnostics and for tests to assert.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::SessionLimit => "ACP_SESSION_LIMIT",
            Self::PendingLimit => "ACP_PENDING_LIMIT",
            Self::DuplicatePendingId => "ACP_DUPLICATE_PENDING_ID",
            Self::UnknownRequestId => "ACP_UNKNOWN_REQUEST_ID",
            Self::PermissionAlreadyCancelled => "ACP_PERMISSION_ALREADY_CANCELLED",
            Self::CallbackKindMismatch => "ACP_CALLBACK_KIND_MISMATCH",
            Self::OptionNotOffered => "ACP_OPTION_NOT_OFFERED",
            Self::DuplicateSession => "ACP_DUPLICATE_SESSION",
            Self::UnknownSession => "ACP_UNKNOWN_SESSION",
            Self::PromptAlreadyActive => "ACP_PROMPT_ALREADY_ACTIVE",
            Self::SessionNotReady => "ACP_SESSION_NOT_READY",
            Self::LifecycleTransition => "ACP_LIFECYCLE_TRANSITION",
            Self::ConnectionNotReady => "ACP_CONNECTION_NOT_READY",
        }
    }
}

/// A refusal. Carries the rule and a fixed explanation — never a payload, an
/// identifier value or a credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleRejection {
    pub rule: LifecycleRule,
    pub detail: &'static str,
}

impl LifecycleRejection {
    #[must_use]
    pub const fn new(rule: LifecycleRule, detail: &'static str) -> Self {
        Self { rule, detail }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.rule.code()
    }
}

impl core::fmt::Display for LifecycleRejection {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}: {}", self.rule.code(), self.detail)
    }
}

impl std::error::Error for LifecycleRejection {}
