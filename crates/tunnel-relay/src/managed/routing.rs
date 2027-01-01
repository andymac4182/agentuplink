//! Optional allowance for application requests already routed to a withdrawing
//! host. Readiness and device admission still follow the host state directly.

use std::sync::{Arc, OnceLock};

use super::{Duration, Instant, Method, Phase, ServeOptions, watch};

#[derive(Clone, Copy)]
pub(super) struct Grace {
    duration: Duration,
    eligible: fn(&Method, &str) -> bool,
}

impl ServeOptions {
    /// Keep selected HTTP mounts available briefly after an active host
    /// receives Inactive. Use only when traffic may still arrive during
    /// load balancer propagation. Select exact application paths and methods.
    /// Existing admission limits, request filters and authorization still apply.
    ///
    /// This precedes the normal leave window. A stop, termination, control loss
    /// or reactivation interrupts the wait. Allow for both intervals in the
    /// host's withdrawal budget. Plain limits retain immediate refusal.
    ///
    /// # Errors
    /// Refuses zero or more than the configured leave period (at most 30 seconds).
    pub fn with_routing_grace(
        mut self,
        duration: Duration,
        eligible: fn(&Method, &str) -> bool,
    ) -> Result<Self, &'static str> {
        if duration.is_zero()
            || duration > self.limits.leave
            || duration > Duration::from_secs(tunnel_cluster_runtime::config::MAX_LEAVE_SECONDS)
        {
            return Err("invalid routing grace");
        }
        self.grace = Some(Grace { duration, eligible });
        Ok(self)
    }
}

// The controller and sockets share the first observation of withdrawal.
// A late first request or repeated notification cannot extend this deadline.
#[derive(Clone)]
pub(super) struct Withdrawal {
    policy: Grace,
    until: Arc<OnceLock<Instant>>,
}

impl Withdrawal {
    pub(super) fn new(policy: Grace) -> Self {
        Self {
            policy,
            until: Arc::default(),
        }
    }

    fn deadline(&self) -> Instant {
        *self
            .until
            .get_or_init(|| Instant::now() + self.policy.duration)
    }

    pub(super) fn admit(
        &self,
        published: Phase,
        current: Phase,
        method: &Method,
        path: &str,
    ) -> bool {
        if current == published {
            return self.until.get().is_none();
        }
        matches!(published, Phase::Active(_))
            && current == Phase::Inactive
            && Instant::now() < self.deadline()
            && !matches!(path, "/livez" | "/readyz")
            && !path.starts_with("/v1/tunnel/")
            && (self.policy.eligible)(method, path)
    }

    pub(super) async fn wait<T>(&self, updates: &mut watch::Receiver<T>, map: fn(&T) -> Phase) {
        let _ = tokio::time::timeout_at(
            self.deadline(),
            updates.wait_for(|s| map(s) != Phase::Inactive),
        )
        .await;
    }
}
