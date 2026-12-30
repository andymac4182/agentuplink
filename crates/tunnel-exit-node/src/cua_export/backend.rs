//! Startup and recovery share the same read-only probe and negotiation.
//! The export owner serializes both with session admission.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use tokio::time::Instant;
use tunnel_cua::Operation;
use tunnel_cua::capability::{
    CallerGrant, CaptureAuthority, ProbeEvidence, UpstreamSupport, negotiate,
};
use tunnel_cua::endpoint::BackendEndpoint;
use tunnel_cua::lease::SessionId;
use tunnel_cua::outcome::Dispatch;
use tunnel_cua::schema::validate_request;
use tunnel_cua_device::{Dispatcher, SessionFacade, read_commands, request_body};
use tunnel_cua_export::{Health, Supervisor};

use super::monitor::{Monitor, Observation, observe};
use super::{Shared, point_space_agrees};

const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const PROBE_RETRY: Duration = Duration::from_millis(500);

pub(super) struct Ready {
    supervisor: Supervisor,
    endpoint: BackendEndpoint,
    permitted: BTreeSet<Operation>,
    phase: Monitor,
    pub(super) next_check: Instant,
}

impl Ready {
    pub(super) async fn start(shared: &Shared) -> Result<Self, &'static str> {
        let mut supervisor = Supervisor::new(shared.process.clone());
        let endpoint = supervisor
            .start()
            .await
            .map_err(|_| "the cua backend did not start or published no loopback address")?;
        Self::negotiate(shared, supervisor, endpoint).await
    }

    pub(super) async fn stop(mut self, shared: &Shared) {
        self.supervisor.stop(shared.state.as_ref()).await;
    }

    pub(super) async fn restart(mut self, shared: &Shared) -> Result<Self, &'static str> {
        let (_, started) = self.supervisor.restart(shared.state.as_ref()).await;
        let endpoint = started.map_err(|_| "the cua backend did not restart")?;
        Self::negotiate(shared, self.supervisor, endpoint).await
    }

    pub(super) fn session(&self, shared: &Shared, id: SessionId) -> SessionFacade {
        SessionFacade::new(
            Arc::clone(&shared.state),
            Dispatcher::new(self.endpoint, self.permitted.clone())
                .watching(self.supervisor.lifecycle_epoch()),
            id,
            shared.target.clone(),
        )
    }

    pub(super) fn can_admit(&mut self) -> bool {
        if self.phase != Monitor::Draining && !self.supervisor.health().process_is_running() {
            self.phase = observe(self.phase, Observation::Exited);
            self.next_check = Instant::now();
        }
        self.phase == Monitor::Ready
    }

    /// On a failed probe, hold new work until the confirmation. A known
    /// exit skips confirmation. Never probe an endpoint after retirement.
    pub(super) async fn needs_restart(&mut self, shared: &Shared) -> bool {
        if self.phase != Monitor::Draining {
            let result = if !self.supervisor.health().process_is_running() {
                Observation::Exited
            } else {
                shared
                    .counters
                    .health_probes
                    .fetch_add(1, Ordering::Relaxed);
                match probe(shared, &self.supervisor, self.endpoint).await {
                    Some(_) => Observation::Working,
                    None if !self.supervisor.health().process_is_running() => Observation::Exited,
                    None => Observation::ProbeFailed,
                }
            };
            self.phase = observe(self.phase, result);
        }
        self.next_check = Instant::now()
            + match self.phase {
                Monitor::Ready => PROBE_INTERVAL,
                Monitor::Confirming | Monitor::Draining => PROBE_RETRY,
            };
        self.phase == Monitor::Draining
    }

    async fn negotiate(
        shared: &Shared,
        mut supervisor: Supervisor,
        endpoint: BackendEndpoint,
    ) -> Result<Self, &'static str> {
        let deadline = Instant::now() + shared.process.startup;
        let (reading, evidence) = loop {
            if let Some(healthy) = probe(shared, &supervisor, endpoint).await {
                break healthy;
            }
            if !supervisor.health().process_is_running() || Instant::now() >= deadline {
                supervisor.stop(shared.state.as_ref()).await;
                return Err("the cua backend never answered its read-only health probe");
            }
            tokio::time::sleep(PROBE_RETRY).await;
        };

        let commands = match read_commands(endpoint).await {
            Ok(commands) => commands,
            Err(_) => {
                supervisor.stop(shared.state.as_ref()).await;
                return Err("the cua backend's command listing could not be read");
            }
        };
        let authority = CaptureAuthority::from_version_reading(
            &Dispatcher::new(endpoint, BTreeSet::new())
                .read_version()
                .await,
        );
        let upstream = UpstreamSupport::new(&commands, evidence, authority);
        let grant = Operation::ALL
            .into_iter()
            .fold(CallerGrant::none(), CallerGrant::with);
        let permitted = negotiate(&shared.local, &upstream, &grant);

        // A replacement can have a different screen size or scale.
        let declared = shared
            .point_space
            .filter(|space| point_space_agrees(space, &reading));
        shared.counters.point_space_refused.store(
            shared.point_space.is_some() && declared.is_none(),
            Ordering::Relaxed,
        );
        shared.state.declare_point_space(declared);
        Ok(Self {
            supervisor,
            endpoint,
            permitted,
            phase: Monitor::Ready,
            next_check: Instant::now() + PROBE_INTERVAL,
        })
    }
}

/// This facade has permission to read only screen dimensions. It does not
/// borrow a principal's session, renew a lease, or mint a capture identity.
async fn probe(
    shared: &Shared,
    supervisor: &Supervisor,
    endpoint: BackendEndpoint,
) -> Option<(Dispatch, ProbeEvidence)> {
    if !supervisor.health().process_is_running() {
        return None;
    }
    let body = request_body("screen_info", json!({}));
    let limit = shared.limits.request_body();
    let request = validate_request(&body, limit).ok()?;
    let prober = SessionFacade::new(
        Arc::clone(&shared.state),
        Dispatcher::new(endpoint, BTreeSet::from([Operation::ScreenInfo])),
        SessionId::new(0),
        shared.target.clone(),
    );
    let dispatch = prober.handle(&body, limit).await;
    match supervisor.assess(&request, &dispatch) {
        Health::Working(evidence) => Some((dispatch, evidence)),
        _ => None,
    }
}
