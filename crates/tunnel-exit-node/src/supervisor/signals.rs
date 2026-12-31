//! Opt-in process signal handling and a grace period for any host stop source.
use std::time::Duration;

use super::{Cause, StopRequest, StopSource, SupervisorError};
use tokio::time::Instant;

/// The process's stop requests, armed **before** anything else `connect`
/// does (task rows M6-C23 and M6-C27).
///
/// Before this, the only handler was a `tokio::signal::ctrl_c()` future
/// created inside the post-connect select loop. Until that line ran, SIGINT
/// kept the disposition the process inherited and SIGTERM always did: a
/// signal during the TLS/WebSocket handshake either killed the process with
/// no output (default disposition) or was ignored until the handshake
/// deadline reported `DEADLINE_EXCEEDED` (inherited `SIG_IGN`), and SIGTERM
/// killed it in every phase.
///
/// **Inherited `SIG_IGN` is overridden, deliberately.** Installing a handler
/// replaces whatever disposition the process inherited, so a `tunnel-exit-node`
/// started as a background job of a non-interactive shell (which sets SIGINT
/// and SIGQUIT to ignored) now stops on SIGINT too. The reasons, and the
/// alternative that was rejected, are in `docs/runtime.md` ("Stopping
/// `connect` and `serve`"); in short, a stop request that is silently ignored for ten
/// seconds and then reported as a deadline is the defect M6-C27 recorded, and
/// a process that must survive a terminal's Ctrl-C belongs in its own session
/// or under a service manager, not behind an inherited disposition. SIGHUP is
/// **not** handled, so `nohup` keeps working.
pub struct StopSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
}

impl StopSignals {
    /// Register OS signal handlers on the current Tokio runtime. Call once
    /// before connecting. Dropping the source does not restore the original
    /// process signal dispositions. No other supervisor API installs handlers.
    ///
    /// # Errors
    /// Returns a signal error if registration fails.
    pub fn install() -> Result<Self, SupervisorError> {
        let signal_error = |error: std::io::Error| SupervisorError {
            cause: Cause::SignalError,
            message: format!("could not install the stop-signal handlers: {error}"),
            retryable: false,
        };
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt()).map_err(signal_error)?,
                terminate: signal(SignalKind::terminate()).map_err(signal_error)?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                ctrl_c: tokio::signal::windows::ctrl_c().map_err(signal_error)?,
            })
        }
    }
}

/// The CLI's stop requests are the process's signals. The third spelling,
/// `tunnel-exit-node disconnect` on the supervisor socket (M0-03), is merged
/// in by the library loop, which owns that socket (task row E1-07).
impl StopSource for StopSignals {
    /// Wait for the next stop request. Cancel-safe, so it can sit in a
    /// `select!` loop without losing a delivery.
    async fn recv(&mut self) -> Result<StopRequest, SupervisorError> {
        let closed = || SupervisorError {
            cause: Cause::SignalError,
            message: "the stop-signal stream closed".to_owned(),
            retryable: false,
        };
        #[cfg(unix)]
        {
            tokio::select! {
                received = self.interrupt.recv() => received.map(|()| StopRequest::Interrupt).ok_or_else(closed),
                received = self.terminate.recv() => received.map(|()| StopRequest::Terminate).ok_or_else(closed),
            }
        }
        #[cfg(windows)]
        {
            self.ctrl_c
                .recv()
                .await
                .map(|()| StopRequest::Interrupt)
                .ok_or_else(closed)
        }
    }
}

/// Turn the first request from a host stop source into a bounded drain.
/// The second request wins immediately. If the grace period expires first,
/// the supervisor receives a second stop to abandon its remaining wait.
/// Only requests from the wrapped source start the clock. A disconnect
/// received independently on the supervisor socket keeps its own bounds.
pub struct BoundedStop<S> {
    source: S,
    grace: Duration,
    deadline: Option<Instant>,
    timed_out: bool,
}

impl<S: StopSource> BoundedStop<S> {
    /// Wrap a cancel-safe stop source. Zero grace requests immediate escalation.
    #[must_use]
    pub fn new(source: S, grace: Duration) -> Self {
        Self {
            source,
            grace,
            deadline: None,
            timed_out: false,
        }
    }

    /// Whether a stop was delivered by the wrapped source.
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.deadline.is_some()
    }

    /// Whether this source delivered a second stop because grace expired.
    #[must_use]
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }
}

impl<S: StopSource + Send> StopSource for BoundedStop<S> {
    async fn recv(&mut self) -> Result<StopRequest, SupervisorError> {
        if let Some(deadline) = self.deadline {
            tokio::select! {
                biased;
                request = self.source.recv() => request,
                () = tokio::time::sleep_until(deadline) => {
                    self.timed_out = true;
                    Ok(StopRequest::Embedder)
                }
            }
        } else {
            let request = self.source.recv().await?;
            let now = Instant::now();
            // Fail closed on an unrepresentable deadline.
            self.deadline = Some(now.checked_add(self.grace).unwrap_or(now));
            Ok(request)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::StopChannel;

    #[tokio::test(start_paused = true)]
    async fn cancelling_receives_does_not_restart_grace() {
        let (handle, source) = StopChannel::new();
        let mut stop = BoundedStop::new(source, Duration::from_secs(10));
        let tick = Duration::from_secs(3);
        assert!(tokio::time::timeout(tick, stop.recv()).await.is_err());
        assert!(!stop.stopping());
        handle.request();
        assert_eq!(stop.recv().await.unwrap(), StopRequest::Embedder);
        assert!(stop.stopping());
        let then = Instant::now();
        for _ in 0..3 {
            assert!(tokio::time::timeout(tick, stop.recv()).await.is_err());
        }
        assert!(!stop.timed_out());
        assert_eq!(stop.recv().await.unwrap(), StopRequest::Embedder);
        assert!(stop.timed_out());
        assert_eq!(then.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn explicit_second_stop_skips_remaining_grace() {
        let (handle, source) = StopChannel::new();
        let mut stop = BoundedStop::new(source, Duration::from_secs(10));
        handle.abandon();
        let then = Instant::now();
        stop.recv().await.unwrap();
        stop.recv().await.unwrap();
        assert!(!stop.timed_out());
        assert_eq!(then.elapsed(), Duration::ZERO);
    }
}
