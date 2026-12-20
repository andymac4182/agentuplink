use super::Profile;
use futures_util::stream::{self, FuturesUnordered, StreamExt, TryStreamExt};
use std::time::{Duration, Instant};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tunnel_catalog::{Catalog, RedisCatalog};
use tunnel_exit_node::{
    ConnectConfig, ConnectOptions, ConnectionHandle, CredentialConfig, HttpProxyConfig,
    LocalExport, LocalExportKind,
};
use uuid::Uuid;

const READINESS_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_ONE_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_DEADLINE: Duration = Duration::from_secs(60);
const STOP_CONCURRENCY: usize = 128;

const ERR_NO_PROFILES: &str = "fleet requires at least one profile";
const ERR_CONCURRENCY: &str = "fleet concurrency must be positive";
const ERR_RATE: &str = "fleet startup rate must be positive";
const ERR_PROFILE: &str = "fleet profile is invalid";
const ERR_CREDENTIALS: &str = "fleet credentials could not be pinned";
const ERR_CONNECT: &str = "fleet session could not connect";
const ERR_READINESS: &str = "fleet session did not become ready";
const ERR_ROTATION_REGRESSION: &str = "fleet scheduled rotation count regressed";
const ERR_STOP: &str = "fleet session could not stop";
const ERR_STOP_DEADLINE: &str = "fleet teardown deadline elapsed";

#[derive(Clone, Copy)]
pub(super) enum VerificationMode {
    Peek,
    Advance,
}

/// The in-process idle connector fleet.
///
/// Each handle owns one real M2 control/data pair.  The fleet intentionally
/// stores no payloads or identifiers in its aggregate state; the initial
/// session IDs are retained only to count session changes after rotation or a
/// transport failure.
pub(super) struct Fleet {
    handles: Vec<ConnectionHandle>,
    sessions: Vec<Registered>,
    startup_latencies_ms: Vec<u64>,
}

struct Registered {
    tenant: Uuid,
    device: Uuid,
    session_id: String,
    epoch: u64,
    baseline_rotations: u64,
    observed_rotations: u64,
}

impl Registered {
    fn rotation_progress(
        &mut self,
        scheduled: u64,
        mode: VerificationMode,
    ) -> Result<bool, &'static str> {
        if scheduled < self.observed_rotations {
            return Err(ERR_ROTATION_REGRESSION);
        }
        self.observed_rotations = scheduled;
        let advanced = scheduled > self.baseline_rotations;
        if matches!(mode, VerificationMode::Advance) {
            self.baseline_rotations = scheduled;
        }
        Ok(advanced)
    }
}

struct SessionObservation {
    ready: bool,
    scheduled: u64,
    recoveries: u64,
    socket_receive_timeouts: u64,
    candidate: bool,
    session_changed: bool,
}

#[derive(Default)]
struct SnapshotCounters {
    ready: u64,
    rotations_min: u64,
    rotations_max: u64,
    rotations_sum: u64,
    rotated: u64,
    recoveries_min: u64,
    recoveries_max: u64,
    recoveries_sum: u64,
    session_changes: u64,
    timeouts: u64,
    candidates: u64,
}

impl SnapshotCounters {
    fn new() -> Self {
        Self {
            rotations_min: u64::MAX,
            recoveries_min: u64::MAX,
            ..Self::default()
        }
    }

    fn record(&mut self, observation: &SessionObservation) {
        self.ready += u64::from(observation.ready);
        self.rotations_min = self.rotations_min.min(observation.scheduled);
        self.rotations_max = self.rotations_max.max(observation.scheduled);
        self.rotations_sum = self.rotations_sum.saturating_add(observation.scheduled);
        self.rotated += u64::from(observation.scheduled > 0);
        self.recoveries_min = self.recoveries_min.min(observation.recoveries);
        self.recoveries_max = self.recoveries_max.max(observation.recoveries);
        self.recoveries_sum = self.recoveries_sum.saturating_add(observation.recoveries);
        self.session_changes += u64::from(observation.session_changed);
        self.timeouts = self
            .timeouts
            .saturating_add(observation.socket_receive_timeouts);
        self.candidates += u64::from(observation.candidate);
    }

    fn finish(self, connected: u64, latencies: &[u64]) -> serde_json::Value {
        let rotations_min = if connected == 0 {
            0
        } else {
            self.rotations_min
        };
        let recoveries_min = if connected == 0 {
            0
        } else {
            self.recoveries_min
        };
        let startup_latency_ms_sum = latencies
            .iter()
            .copied()
            .fold(0_u64, |sum, latency| sum.saturating_add(latency));

        serde_json::json!({
            "connected": connected,
            "ready": self.ready,
            "not_ready": connected.saturating_sub(self.ready),
            "rotations_min": rotations_min,
            "rotations_max": self.rotations_max,
            "rotations_sum": self.rotations_sum,
            "rotated": self.rotated,
            "recoveries_min": recoveries_min,
            "recoveries_max": self.recoveries_max,
            "recoveries_sum": self.recoveries_sum,
            "session_changes": self.session_changes,
            "socket_timeouts": self.timeouts,
            "candidates": self.candidates,
            "startup_count": latencies.len() as u64,
            "startup_latency_ms_min": latencies.first().copied().unwrap_or(0),
            "startup_latency_ms_p50": percentile(latencies, 50, 100),
            "startup_latency_ms_p95": percentile(latencies, 95, 100),
            "startup_latency_ms_max": latencies.last().copied().unwrap_or(0),
            "startup_latency_ms_sum": startup_latency_ms_sum,
        })
    }
}

fn observe_session(handle: &ConnectionHandle, initial: &Registered) -> SessionObservation {
    let readiness = handle.readiness();
    let ready = readiness.borrow().is_ready();
    let status = handle.status();
    let status = status.borrow();
    let scheduled = status
        .rotations_completed
        .saturating_sub(status.recoveries_completed);
    SessionObservation {
        ready,
        scheduled,
        recoveries: status.recoveries_completed,
        socket_receive_timeouts: status.socket_receive_timeouts,
        candidate: status.candidate_connection_id.is_some(),
        session_changed: status.session_id.as_deref() != Some(initial.session_id.as_str())
            || status.epoch != Some(initial.epoch),
    }
}

/// Establish a paced, bounded set of real M2 connector sessions.
pub(super) async fn connect(
    profiles: Vec<Profile>,
    concurrency: usize,
    per_second: usize,
) -> Result<Fleet, &'static str> {
    if profiles.is_empty() {
        return Err(ERR_NO_PROFILES);
    }
    if concurrency == 0 {
        return Err(ERR_CONCURRENCY);
    }
    if per_second == 0 {
        return Err(ERR_RATE);
    }

    let period_nanos = (1_000_000_000_u64 / per_second as u64).max(1);
    let mut ticker = interval(Duration::from_nanos(period_nanos));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut profiles = profiles.into_iter();
    let mut input_exhausted = false;
    let mut pending = FuturesUnordered::new();
    let mut handles = Vec::with_capacity(profiles.size_hint().0);
    let mut sessions = Vec::with_capacity(handles.capacity());
    let mut startup_latencies_ms = Vec::with_capacity(handles.capacity());

    loop {
        if input_exhausted && pending.is_empty() {
            break;
        }

        tokio::select! {
            result = pending.next(), if !pending.is_empty() => {
                match result {
                    Some(Ok((handle, latency_ms, session))) => {
                        handles.push(handle);
                        sessions.push(session);
                        startup_latencies_ms.push(latency_ms);
                        super::progress("connected", handles.len())?;
                    }
                    Some(Err(error)) => {
                        drop(pending);
                        let _ = stop_handles(handles).await;
                        return Err(error);
                    }
                    None => {
                        input_exhausted = true;
                    }
                }
            }
            _ = ticker.tick(), if !input_exhausted && pending.len() < concurrency => {
                match profiles.next() {
                    Some(profile) => pending.push(connect_one(profile)),
                    None => input_exhausted = true,
                }
            }
        }
    }

    startup_latencies_ms.sort_unstable();
    Ok(Fleet {
        handles,
        sessions,
        startup_latencies_ms,
    })
}

impl Fleet {
    /// Read every owner directly, away from timed requests. A connection
    /// handle alone cannot prove the relay still owns its Redis lease.
    pub(super) async fn verify_leases(
        &self,
        catalog: &RedisCatalog,
    ) -> Result<serde_json::Value, &'static str> {
        let deadlines = stream::iter(self.sessions.iter())
            .map(|expected| async move {
                let claim = catalog
                    .current_owner(expected.tenant, expected.device, chrono::Utc::now())
                    .await
                    .map_err(|_| "owner read failed")?
                    .ok_or("owner missing")?;
                let remaining = (claim.lease_expires_at - chrono::Utc::now()).num_milliseconds();
                if claim.token.session_id != expected.session_id
                    || claim.token.tenant_id != expected.tenant
                    || claim.token.device_id != expected.device
                    || claim.token.epoch != expected.epoch
                    || remaining <= 0
                {
                    return Err("owner changed or expired");
                }
                Ok(remaining)
            })
            .buffer_unordered(16)
            .try_collect::<Vec<_>>()
            .await?;
        Ok(serde_json::json!({"verified":deadlines.len(), "minRemainingMs":deadlines.iter().min()}))
    }

    /// Return only numeric, payload-free fleet counters.
    pub(super) fn snapshot(&self) -> Result<serde_json::Value, &'static str> {
        if self.handles.len() != self.sessions.len() {
            return Err(ERR_PROFILE);
        }

        let connected = self.handles.len() as u64;
        let mut counters = SnapshotCounters::new();
        for (handle, initial) in self.handles.iter().zip(&self.sessions) {
            counters.record(&observe_session(handle, initial));
        }
        Ok(counters.finish(connected, &self.startup_latencies_ms))
    }

    /// Read the current status and either peek at or consume each session's
    /// rotation progress. Ordinary snapshots deliberately leave these
    /// baselines untouched.
    pub(super) fn snapshot_for_verification(
        &mut self,
        mode: VerificationMode,
    ) -> Result<(serde_json::Value, usize), &'static str> {
        if self.handles.len() != self.sessions.len() {
            return Err(ERR_PROFILE);
        }

        let connected = self.handles.len() as u64;
        let mut counters = SnapshotCounters::new();
        let mut rotated_since_verification = 0;
        for (handle, session) in self.handles.iter().zip(&mut self.sessions) {
            let observation = observe_session(handle, session);
            rotated_since_verification +=
                usize::from(session.rotation_progress(observation.scheduled, mode)?);
            counters.record(&observation);
        }
        Ok((
            counters.finish(connected, &self.startup_latencies_ms),
            rotated_since_verification,
        ))
    }

    /// Gracefully stop all sessions under both per-handle and fleet deadlines.
    pub(super) async fn stop(self) -> Result<(), &'static str> {
        stop_handles(self.handles).await
    }
}

async fn connect_one(
    profile: Profile,
) -> Result<(ConnectionHandle, u64, Registered), &'static str> {
    if profile.port == 0 {
        return Err(ERR_PROFILE);
    }

    let started = Instant::now();
    let config = ConnectConfig {
        device_id: profile.device_id.to_string(),
        relay_url: format!("wss://127.0.0.1:{}/v1/tunnel/control", profile.port),
        credentials: CredentialConfig {
            client_certificate: profile.certificate,
            client_key: profile.key,
            server_ca: profile.ca,
            ..Default::default()
        },
        exports: [(
            profile.service_id.to_string(),
            LocalExport {
                kind: LocalExportKind::HttpForward,
                proxy: Some(HttpProxyConfig {
                    upstream: format!("http://127.0.0.1:{}", profile.origin_port),
                    host_header: Some(profile.host_header.to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let config = tokio::task::spawn_blocking(move || {
        let mut config = config;
        config.credentials.pin().map_err(|_| ERR_CREDENTIALS)?;
        Ok::<_, &'static str>(config)
    })
    .await
    .map_err(|_| ERR_CREDENTIALS)??;
    let options = ConnectOptions::new(config);
    let cancellation = options.cancellation.clone();
    let mut handle = match timeout(READINESS_TIMEOUT, tunnel_exit_node::connect(options)).await {
        Ok(Ok(handle)) => handle,
        Ok(Err(_)) => {
            cancellation.cancel();
            return Err(ERR_CONNECT);
        }
        Err(_) => {
            cancellation.cancel();
            return Err(ERR_READINESS);
        }
    };

    let session = match timeout(READINESS_TIMEOUT, handle.wait_ready()).await {
        Ok(Ok(session)) => session,
        Ok(Err(_)) | Err(_) => {
            let _ = timeout(STOP_ONE_TIMEOUT, handle.stop()).await;
            return Err(ERR_READINESS);
        }
    };

    Ok((
        handle,
        started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        Registered {
            tenant: profile.tenant_id,
            device: profile.device_id,
            session_id: session.session_id,
            epoch: session.epoch,
            baseline_rotations: 0,
            observed_rotations: 0,
        },
    ))
}

async fn stop_handles(handles: Vec<ConnectionHandle>) -> Result<(), &'static str> {
    if handles.is_empty() {
        return Ok(());
    }

    let stopping = stream::iter(
        handles
            .into_iter()
            .map(|handle| async move { timeout(STOP_ONE_TIMEOUT, handle.stop()).await }),
    )
    .buffer_unordered(STOP_CONCURRENCY)
    .collect::<Vec<_>>();

    let results = timeout(STOP_DEADLINE, stopping)
        .await
        .map_err(|_| ERR_STOP_DEADLINE)?;
    if results.iter().any(|result| !matches!(result, Ok(Ok(())))) {
        return Err(ERR_STOP);
    }
    Ok(())
}

fn percentile(sorted: &[u64], numerator: usize, denominator: usize) -> u64 {
    if sorted.is_empty() || denominator == 0 {
        return 0;
    }
    let index = (sorted.len() * numerator)
        .div_ceil(denominator)
        .saturating_sub(1);
    sorted[index.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_baseline_advance_peek_peek_advance_handles_repeated_counts() {
        let mut session = Registered {
            tenant: Uuid::nil(),
            device: Uuid::nil(),
            session_id: String::new(),
            epoch: 0,
            baseline_rotations: 0,
            observed_rotations: 0,
        };

        assert_eq!(
            session.rotation_progress(1, VerificationMode::Advance),
            Ok(true)
        );
        assert_eq!(session.baseline_rotations, 1);
        assert_eq!(
            session.rotation_progress(2, VerificationMode::Peek),
            Ok(true)
        );
        assert_eq!(session.baseline_rotations, 1);
        assert_eq!(
            session.rotation_progress(2, VerificationMode::Peek),
            Ok(true)
        );
        assert_eq!(session.baseline_rotations, 1);
        assert_eq!(
            session.rotation_progress(2, VerificationMode::Advance),
            Ok(true)
        );
        assert_eq!(session.baseline_rotations, 2);
        assert_eq!(
            session.rotation_progress(2, VerificationMode::Advance),
            Ok(false)
        );
    }

    #[test]
    fn rotation_baseline_rejects_regression() {
        let mut session = Registered {
            tenant: Uuid::nil(),
            device: Uuid::nil(),
            session_id: String::new(),
            epoch: 0,
            baseline_rotations: 1,
            observed_rotations: 1,
        };

        assert_eq!(
            session.rotation_progress(2, VerificationMode::Peek),
            Ok(true)
        );
        for mode in [VerificationMode::Peek, VerificationMode::Advance] {
            assert_eq!(
                session.rotation_progress(1, mode),
                Err(ERR_ROTATION_REGRESSION)
            );
        }
        assert_eq!(session.baseline_rotations, 1);
        assert_eq!(session.observed_rotations, 2);
    }
}
