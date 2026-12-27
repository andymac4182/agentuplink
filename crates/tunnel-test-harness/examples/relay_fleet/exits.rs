//! Many real exits of one kind in this process, each coming back by itself.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::{sync::watch, time::MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tunnel_exit_node::{
    ConnectConfig, ConnectionConfig, ConnectionTransport, CredentialConfig, HttpProxyConfig,
    LocalExport, LocalExportKind,
    connector::{self, ConnectorOptions},
    credentials::PinnedCredentials,
    supervisor::{
        self, OfflineStop, Resilience, StopChannel, SupervisorIpcMode, SupervisorOptions,
    },
};
use uuid::Uuid;

use crate::{Arguments, Exit, Failure, Fleet, Kind};

/// What the whole process counts, and says each second.
#[derive(Default)]
pub struct Counts {
    ready: AtomicI64,
    connects: AtomicU64,
    losses: AtomicU64,
    ended: AtomicU64,
    pub notes: AtomicU64,
    /// Private exits report cumulative milliseconds between attempts, in
    /// failed attempts and in successful ones. T3 has no attempt events.
    waited: AtomicU64,
    failed: AtomicU64,
    joined: AtomicU64,
    attempts: AtomicU64,
    pub(super) answered: AtomicU64,
    changed: AtomicBool,
}

impl Counts {
    /// One more is in, or one fewer.
    pub fn is_in(&self, is_in: bool) {
        if is_in {
            self.ready.fetch_add(1, Ordering::Relaxed);
            self.connects.fetch_add(1, Ordering::Relaxed);
        } else {
            self.ready.fetch_sub(1, Ordering::Relaxed);
            self.losses.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Print them twice a second for as long as the process lives.
    pub fn tell(self: Arc<Self>) {
        let started = Instant::now();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(Duration::from_millis(500));
            loop {
                ticks.tick().await;
                let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
                println!(
                    "{}",
                    json!({
                        "seconds": started.elapsed().as_secs_f64(),
                        "ready": self.ready.load(Ordering::Relaxed),
                        "connects": read(&self.connects),
                        "losses": read(&self.losses),
                        "ended": read(&self.ended),
                        "waited": read(&self.waited),
                        "failed": read(&self.failed),
                        "joined": read(&self.joined),
                        "attempts": read(&self.attempts),
                        "answered": read(&self.answered),
                    })
                );
            }
        });
    }
}

/// The Linux driver and all exit processes use the same monotonic clock.
/// Keep nanoseconds until the pass mark has been compared.
#[cfg(unix)]
pub(super) fn now_ns() -> u64 {
    use rustix::time::{ClockId, clock_gettime};
    let now = clock_gettime(ClockId::Monotonic);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[cfg(not(unix))]
pub(super) fn now_ns() -> u64 {
    unreachable!("fleet restart measurement requires a Unix monotonic clock")
}

/// A single writer per exit. The latest readiness and one bounded failure
/// replace an unbounded stream of reconnect notifications.
#[derive(Default)]
pub(super) struct Status {
    pub ready_ns: u64,
    last: Option<(f64, String)>,
}

pub(super) type States = Arc<[watch::Receiver<Status>]>;

async fn keep_last(path: PathBuf, from: usize, states: States, counts: Arc<Counts>) {
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    counts.changed.store(true, Ordering::Release);
    loop {
        ticks.tick().await;
        if !counts.changed.swap(false, Ordering::Acquire) {
            continue;
        }
        let mut lines = String::new();
        for (index, state) in states.iter().enumerate() {
            let state = state.borrow();
            if let Some((at, code)) = &state.last {
                let line = json!({"exit": from + index, "ready": state.ready_ns != 0,
                                  "at": at, "last": code});
                lines.push_str(&line.to_string());
                lines.push('\n');
            }
        }
        let temp = path.with_extension("tmp");
        if tokio::fs::write(&temp, lines).await.is_err()
            || tokio::fs::rename(&temp, &path).await.is_err()
        {
            eprintln!("could not save the last failure of each exit");
            break;
        }
    }
}

/// Counts one exit's sessions.
struct Seen {
    counts: Arc<Counts>,
    exit: usize,
    status: Option<watch::Sender<Status>>,
    since: Instant,
    ready: AtomicBool,
}

impl Seen {
    fn is_ready(&self, ready: bool) {
        let was_ready = self.ready.swap(ready, Ordering::Relaxed);
        if ready != was_ready
            && let Some(status) = &self.status
        {
            status.send_modify(|s| s.ready_ns = if ready { now_ns() } else { 0 });
            self.counts.changed.store(true, Ordering::Release);
        }
        if ready && !was_ready {
            self.counts.ready.fetch_add(1, Ordering::Relaxed);
            self.counts.connects.fetch_add(1, Ordering::Relaxed);
        } else if !ready {
            self.counts.losses.fetch_add(1, Ordering::Relaxed);
            if was_ready {
                self.counts.ready.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn finish(&self, failed: bool) {
        let was_ready = self.ready.load(Ordering::Relaxed);
        if was_ready {
            self.is_ready(false);
        }
        self.counts.ended.fetch_add(1, Ordering::Relaxed);
        // Keep a terminal rejection's specific code.
        if was_ready
            || self
                .status
                .as_ref()
                .is_none_or(|s| s.borrow().last.is_none())
        {
            self.record_failure(if failed {
                "exit failed"
            } else {
                "exit stopped"
            });
        }
    }

    fn record_failure(&self, code: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        if self.counts.notes.fetch_add(1, Ordering::Relaxed) < 5_000 {
            eprintln!("{now:.3} exit {}: {code}", self.exit);
        }
        if let Some(status) = &self.status {
            status.send_modify(|s| s.last = Some((now, code.chars().take(120).collect())));
            self.counts.changed.store(true, Ordering::Release);
        }
    }
}

impl supervisor::Observer for Seen {
    fn event(&mut self, event: supervisor::Event<'_>) {
        match event {
            supervisor::Event::Ready { .. } => {
                let spent = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.counts.joined.fetch_add(spent, Ordering::Relaxed);
                self.is_ready(true);
            }
            supervisor::Event::Reconnecting { .. } => {
                let spent = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.counts.waited.fetch_add(spent, Ordering::Relaxed);
                self.counts.attempts.fetch_add(1, Ordering::Relaxed);
                self.since = Instant::now();
            }
            supervisor::Event::Disconnected { code, .. } => {
                if !self.ready.load(Ordering::Relaxed) {
                    let spent = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
                    self.counts.failed.fetch_add(spent, Ordering::Relaxed);
                }
                self.since = Instant::now();
                self.is_ready(false);
                self.record_failure(code);
            }
            _ => {}
        }
    }
}

/// Record T3 transitions at the callback, before any later restart can
/// turn a queued notification from a previous session into a fresh one.
impl connector::Observer for Seen {
    fn event(&self, event: &connector::Event) {
        match event {
            connector::Event::Connected { .. } => self.is_ready(true),
            connector::Event::Disconnected { code, .. } => {
                self.is_ready(false);
                self.record_failure(&format!("disconnected: {code:?}"));
            }
            connector::Event::Rejected { code } => {
                self.is_ready(false);
                self.record_failure(&format!("rejected: {code:?}"));
            }
            _ => {}
        }
    }
}

fn own(
    kind: Kind,
    fleet: &Fleet,
    ca: &[u8],
    (device, service): (Uuid, Uuid),
    (certificate, key): (&str, &str),
) -> Result<SupervisorOptions, Failure> {
    let pinned = PinnedCredentials::from_pem(certificate.as_bytes(), key.as_bytes(), ca)
        .map_err(|error| error.to_string())?;
    let config = ConnectConfig {
        device_id: device.to_string(),
        relay_url: format!(
            "wss://{}:{}/v1/tunnel/control",
            fleet.host, fleet.device_port
        ),
        credentials: CredentialConfig {
            pinned: Some(pinned),
            ..Default::default()
        },
        connection: ConnectionConfig {
            transport: match kind {
                Kind::Masque => ConnectionTransport::Masque,
                Kind::MasqueH2 => ConnectionTransport::MasqueH2,
                Kind::WebSocket | Kind::T3 => ConnectionTransport::WebSocket,
            },
            ..Default::default()
        },
        exports: [(
            service.to_string(),
            LocalExport {
                kind: LocalExportKind::HttpForward,
                proxy: Some(HttpProxyConfig {
                    upstream: format!("http://127.0.0.1:{}", fleet.origin_port),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    Ok(SupervisorOptions {
        config,
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        resilience: Resilience::Unattended,
        reconnect_now: Default::default(),
    })
}

async fn hold(kind: Kind, exit: Exit, place: Arc<(Fleet, Vec<u8>, PathBuf)>, mut seen: Seen) {
    let (fleet, ca, directory) = &*place;
    let failed = match exit {
        Exit::Own {
            device,
            service,
            certificate,
            key,
        } => match own(kind, fleet, ca, (device, service), (&certificate, &key)) {
            Ok(options) => {
                let (_running, mut stop) = StopChannel::new();
                supervisor::run(options, &mut stop, &mut seen)
                    .await
                    .is_err()
            }
            Err(_) => true,
        },
        Exit::T3 { token, .. } => {
            let options = ConnectorOptions {
                token,
                state_dir: directory.join("machines"),
                extra_ca_file: Some(directory.join("public-ca.pem")),
                proxy: None,
                allow_file: None,
                sealing: None,
            };
            let seen = Arc::new(seen);
            let result = connector::run(options, seen.clone(), CancellationToken::new()).await;
            seen.finish(result.is_err());
            return;
        }
    };
    seen.finish(failed);
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let kind: Kind = arguments.get("kind", Kind::WebSocket)?;
    let (from, count) = (arguments.get("from", 0)?, arguments.get("count", 100)?);
    let rate: u32 = arguments.get("rate", 100)?;
    let fleet = arguments.fleet()?;
    let exits = arguments.exits(kind, from, count)?;
    let ca = std::fs::read(arguments.directory.join("device-server-ca.pem"))?;
    let counts = Arc::new(Counts::default());
    let last: String = arguments.get("last", String::new())?;
    let mark: String = arguments.get("mark", String::new())?;
    if !cfg!(unix) && (!last.is_empty() || !mark.is_empty()) {
        return Err("fleet restart measurement needs a Unix host".into());
    }
    let mut senders = Vec::new();
    if !mark.is_empty() || !last.is_empty() {
        if exits.len() != count {
            return Err("missing fleet exits".into());
        }
        let (writers, readers): (Vec<_>, Vec<_>) = (0..count)
            .map(|_| watch::channel(Status::default()))
            .unzip();
        senders = writers;
        let states: States = readers.into();
        if !last.is_empty() {
            tokio::spawn(keep_last(last.into(), from, states.clone(), counts.clone()));
        }
        if !mark.is_empty() {
            crate::call::askers(arguments, &exits, states, from, mark.into(), counts.clone())?;
        }
    }
    counts.clone().tell();
    let place = Arc::new((fleet, ca, arguments.directory.clone()));
    let mut ticks = tokio::time::interval(Duration::from_secs(1) / rate.max(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut senders = senders.into_iter();
    for (index, exit) in exits.into_iter().enumerate() {
        ticks.tick().await;
        let seen = Seen {
            counts: counts.clone(),
            exit: from + index,
            status: senders.next(),
            since: Instant::now(),
            ready: AtomicBool::new(false),
        };
        tokio::spawn(hold(kind, exit, place.clone(), seen));
    }
    std::future::pending().await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn observed() -> (Seen, watch::Receiver<Status>) {
        let (tx, rx) = watch::channel(Status::default());
        let seen = Seen {
            counts: Arc::new(Counts::default()),
            exit: 3,
            status: Some(tx),
            since: Instant::now(),
            ready: AtomicBool::new(false),
        };
        (seen, rx)
    }

    #[test]
    fn a_repeated_t3_ready_is_not_a_new_registration_and_a_rejection_survives_exit() {
        use connector::Observer;
        let (seen, mut state) = observed();
        let ready = connector::Event::Connected {
            hostname: "test.fleet.test".into(),
            origin: "http://127.0.0.1:1".into(),
        };
        seen.event(&ready);
        assert_ne!(state.borrow_and_update().ready_ns, 0);
        seen.event(&ready);
        assert!(!state.has_changed().unwrap());
        assert_eq!(seen.counts.connects.load(Ordering::Relaxed), 1);
        seen.event(&connector::Event::Disconnected {
            code: connector::Disconnect::SessionEnded,
            retry_in_ms: 500,
        });
        assert_eq!(state.borrow().ready_ns, 0);
        seen.event(&connector::Event::Rejected {
            code: connector::Rejection::DeviceRevoked,
        });
        seen.finish(false);
        assert_eq!(seen.counts.ready.load(Ordering::Relaxed), 0);
        assert_eq!(seen.counts.ended.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.borrow().last.as_ref().unwrap().1,
            "rejected: DeviceRevoked"
        );
    }

    #[test]
    fn private_disconnect_clears_readiness_and_keeps_only_the_failure_code() {
        use supervisor::Observer;
        let (mut seen, state) = observed();
        seen.event(supervisor::Event::Ready {
            session_id: "test",
            epoch: 1,
            generation: 1,
            failure_policy: "test",
        });
        assert_ne!(state.borrow().ready_ns, 0);
        seen.event(supervisor::Event::Disconnected {
            attempt: 1,
            sessions: 1,
            session_id: Some("test"),
            ready_ms: Some(500),
            code: "test_code",
            message: "details are discarded",
        });
        assert_eq!(state.borrow().ready_ns, 0);
        assert_eq!(state.borrow().last.as_ref().unwrap().1, "test_code");
        seen.event(supervisor::Event::Reconnecting {
            attempt: 1,
            sessions: 1,
        });
        assert_eq!(seen.counts.attempts.load(Ordering::Relaxed), 1);
        assert_eq!(state.borrow().ready_ns, 0);
    }
}
