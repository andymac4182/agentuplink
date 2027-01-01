//! Optional allowance for application requests already routed to a withdrawing
//! host. Readiness and device admission still follow the host state directly.

use std::sync::{Arc, OnceLock};

use uuid::Uuid;

use super::{Duration, Instant, Method, Phase, ServeOptions, watch};

#[derive(Clone, Copy)]
pub(super) struct Grace {
    duration: Duration,
    handoff: Option<Handoff>,
    eligible: fn(&Method, &str) -> bool,
}

#[derive(Clone, Copy)]
pub(super) struct Handoff {
    pub tenant: Uuid,
    pub exit: Uuid,
    pub reserve: Uuid,
}

impl ServeOptions {
    /// While late HTTP requests can still arrive, offer one idle exit to
    /// the replacement pool. Supply two distinct, interchangeable group
    /// members in the same order on every relay. Only the exact current
    /// owner may release the first member, after observing a route to the
    /// reserve. The reserve is a liveness hint, not an availability guarantee.
    /// A missing, recent or busy exit still follows normal retirement.
    ///
    /// # Errors
    /// Requires routing grace, non-nil IDs and distinct members.
    pub fn with_early_handoff(
        mut self,
        tenant: Uuid,
        exit: Uuid,
        reserve: Uuid,
    ) -> Result<Self, &'static str> {
        if tenant.is_nil() || exit.is_nil() || reserve.is_nil() || exit == reserve {
            return Err("invalid exit handoff pair");
        }
        let grace = self
            .grace
            .as_mut()
            .ok_or("early handoff needs routing grace")?;
        grace.handoff = Some(Handoff {
            tenant,
            exit,
            reserve,
        });
        Ok(self)
    }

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
        self.grace = Some(Grace {
            duration,
            eligible,
            handoff: self.grace.and_then(|g| g.handoff),
        });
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

    pub(super) async fn wait<T>(
        &self,
        updates: &mut watch::Receiver<T>,
        map: fn(&T) -> Phase,
        engine: &impl super::Engine,
    ) {
        let deadline = self.deadline();
        // One cancellable task under the existing deadline. Never wait for a
        // catalog read on rollback. A successful release does not end grace.
        let offer = async {
            if let Some(pair) = self.policy.handoff {
                for _ in 0..20 {
                    if Instant::now() >= deadline || engine.handoff(pair).await {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            biased;
            _ = updates.wait_for(|s| map(s) != Phase::Inactive) => {}
            _ = tokio::time::sleep_until(deadline) => {}
            () = offer => {}
        }
    }
}
