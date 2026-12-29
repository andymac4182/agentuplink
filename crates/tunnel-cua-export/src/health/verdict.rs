//! Lifecycle and probe verdicts used by the export supervisor.

use tunnel_cua::capability::ProbeEvidence;
use tunnel_cua::outcome::{FailureCode, NotDispatched};

/// What supervision knows about the backend.
///
/// Ordered from "nothing is running" to "something is running and has been
/// shown to act". **The last is the only one that permits an operation to be
/// dispatched**, and it is the only one that carries evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Health {
    /// No backend has been started under this supervisor.
    ///
    /// Distinct from [`Health::Exited`]: "never started" and "started and
    /// gone" call for different operator actions, and a supervisor that
    /// collapsed them would report a crashed backend as an idle one.
    NotStarted,
    /// A backend process is running and no probe has been taken yet.
    ///
    /// **Not a working verdict.** A supervisor that treated a running process
    /// as a working backend would be the config echo wearing a lifecycle
    /// costume.
    Started,
    /// A probe was dispatched and succeeded. The evidence is carried, so a
    /// caller can see *which* probe answered.
    Working(ProbeEvidence),
    /// A backend process is running and the probe did not succeed.
    Unhealthy(Unhealthy),
    /// The backend process is gone.
    Exited,
}

impl Health {
    /// Whether this verdict permits dispatching a consumer operation.
    ///
    /// `true` for [`Health::Working`] and nothing else. In particular a
    /// [`Health::Started`] backend does **not** qualify: the point of the
    /// probe is that answering on a socket is not acting on a desktop.
    #[must_use]
    pub const fn permits_dispatch(&self) -> bool {
        matches!(self, Self::Working(_))
    }

    /// Whether a backend process exists at all, whatever it can do.
    ///
    /// Deliberately separate from [`Health::permits_dispatch`]: this is the
    /// lifecycle question and that is the health question, and the whole
    /// module exists because they are different.
    #[must_use]
    pub const fn process_is_running(&self) -> bool {
        matches!(self, Self::Started | Self::Working(_) | Self::Unhealthy(_))
    }

    /// The probe evidence behind a working verdict, if there is one.
    #[must_use]
    pub const fn evidence(&self) -> Option<&ProbeEvidence> {
        match self {
            Self::Working(evidence) => Some(evidence),
            _ => None,
        }
    }
}

/// Why a running backend is not working.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Unhealthy {
    /// The probe never reached the backend. The process is up and the socket
    /// is not answering, or the device refused the probe above the dispatch
    /// boundary.
    ProbeNotDispatched(NotDispatched),
    /// The backend answered and reported a failure.
    ///
    /// [`FailureCode::PermissionDenied`] is the case this whole module is
    /// built for: a backend that is present and unpermitted. It is preserved
    /// as a permission denial rather than retried or escalated under another
    /// backend.
    ProbeFailed(FailureCode),
    /// The probe was dispatched and its outcome is not known. The backend is
    /// not shown to be working, and it is not shown to be broken either.
    ProbeUnknown,
    /// **The operation offered as a probe is not one.**
    ///
    /// A caller's bug, not a fact about the host, and it is a distinct arm so
    /// it can never be mistaken for one. `describe` and `version` land here,
    /// which is the whole anti-echo rule: an operation the OS does not gate
    /// cannot report that the OS has permitted anything.
    NotAProbe,
}
