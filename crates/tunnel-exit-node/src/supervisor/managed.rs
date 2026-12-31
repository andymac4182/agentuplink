//! Profile defaults and stop classification for hosts running a supervised exit.

use std::{fmt, time::Duration};

use super::{
    BoundedStop, Observer, OfflineStop, Resilience, StopSource, SupervisorError, SupervisorIpcMode,
    SupervisorOptions, run_with_extensions,
};
use crate::{ClientExtensions, ConnectConfig};

impl SupervisorOptions {
    /// Reconnect under the published failure policy, including a fresh
    /// process's owner-busy grace period. An offline stop ends in order.
    /// The caller explicitly chooses whether the supervisor or the host
    /// enforces single ownership of the local profile. Computer control
    /// remains off. Change individual options before running if needed.
    #[must_use]
    pub fn managed(config: ConnectConfig, ipc: SupervisorIpcMode) -> Self {
        Self {
            config,
            reconnect: true,
            cua_opt_in: false,
            ipc,
            offline_stop: OfflineStop::Ordered,
            owner_busy_startup_grace: true,
            resilience: Resilience::Published,
            reconnect_now: Default::default(),
        }
    }
}

/// Failure of a managed supervisor. Display and debug output omit remote
/// diagnostics. Inspect the original error only in a trusted context.
#[non_exhaustive]
pub enum ManagedError {
    /// A failure before the host asked to stop.
    Running(SupervisorError),
    /// Stopping failed or another explicit request interrupted the stop.
    Stopping(SupervisorError),
    /// The grace period expired and a second stop request was issued.
    GraceExpired,
}

impl fmt::Display for ManagedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Running(_) => "exit supervisor failed",
            Self::Stopping(_) => "exit stop failed",
            Self::GraceExpired => "exit stop grace expired",
        })
    }
}

impl fmt::Debug for ManagedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for ManagedError {}

/// Run the ordinary supervisor with a bounded grace period after the
/// first host stop. No handlers are installed. Pass [`super::StopSignals`]
/// explicitly for process signals or any other host-owned stop source.
/// Grace controls escalation through [`BoundedStop`], not the time taken
/// by the final cleanup. This never detaches a session or restarts a write.
///
/// # Errors
/// Returns [`ManagedError`] if the supervisor fails or grace expires.
pub async fn run_managed<S: StopSource + Send, O: Observer>(
    options: SupervisorOptions,
    extensions: ClientExtensions,
    source: S,
    grace: Duration,
    observer: &mut O,
) -> Result<(), ManagedError> {
    let mut stop = BoundedStop::new(source, grace);
    let result = run_with_extensions(options, extensions, &mut stop, observer).await;
    if stop.timed_out() {
        Err(ManagedError::GraceExpired)
    } else if stop.stopping() {
        result.map_err(ManagedError::Stopping)
    } else {
        result.map_err(ManagedError::Running)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::Cause;

    #[test]
    fn default_diagnostics_have_no_free_form_fields() {
        let error = || SupervisorError {
            cause: Cause::Cancelled,
            message: "private text".into(),
            retryable: false,
        };
        for failure in [
            ManagedError::Running(error()),
            ManagedError::Stopping(error()),
        ] {
            assert!(!format!("{failure:?} {failure}").contains("private text"));
        }
    }
}
