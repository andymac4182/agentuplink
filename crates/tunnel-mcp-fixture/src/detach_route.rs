//! Synthetic process escape routes understood by the fixture protocol.

/// How a descendant gets out of the supervised child's process group.
///
/// **Both routes must be measured, not one.** They leave by different
/// syscalls and a containment mechanism can close one and not the other: a
/// mechanism that only tracked sessions would stop `setsid` and miss
/// `setpgid`, and one that only tracked parentage would stop neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetachRoute {
    /// `setsid`: a brand new session *and* process group, and no controlling
    /// terminal. The classic server-goes-into-the-background move.
    Setsid,
    /// A double fork: the descendant is started by a middle process which
    /// exits immediately, so the descendant is reparented to `init` and its
    /// ancestry back to the supervisor is destroyed, and it is placed in a
    /// process group of its own. This is what a daemonizing server does, and
    /// it defeats containment by parent-chain walking as well as containment
    /// by process group.
    Daemon,
}

impl DetachRoute {
    /// The wire spelling used in tool arguments and argv.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Setsid => "setsid",
            Self::Daemon => "daemon",
        }
    }

    /// Parse the wire spelling. An unknown route is [`None`] rather than a
    /// silent default: a typo in a test must not quietly measure the other
    /// route and report it under the wrong name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "setsid" => Some(Self::Setsid),
            "daemon" => Some(Self::Daemon),
            _ => None,
        }
    }
}
