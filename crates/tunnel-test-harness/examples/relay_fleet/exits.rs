//! Many real exits of one kind in this process, each coming back by itself.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::time::MissedTickBehavior;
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
    /// First calls that were answered, one for each time an exit was ready.
    answered: Arc<AtomicU64>,
    /// Where the time goes of exits that come back, in milliseconds and all
    /// exits together: between attempts, in attempts that failed, and in the
    /// one that did not.
    waited: AtomicU64,
    failed: AtomicU64,
    joined: AtomicU64,
    attempts: AtomicU64,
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
                        "answered": read(&self.answered),
                        "waited": read(&self.waited),
                        "failed": read(&self.failed),
                        "joined": read(&self.joined),
                        "attempts": read(&self.attempts),
                    })
                );
            }
        });
    }
}

/// The newest of an exit: its number, whether it is ready, and what went
/// wrong last.
type News = (usize, bool, Option<String>);

fn unix_seconds() -> f64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    (now.unwrap_or_default().as_secs_f64() * 1_000.0).round() / 1_000.0
}

/// Keep the last failure of each exit in a file, with its time.
async fn keep_last(path: PathBuf, mut news: tokio::sync::mpsc::UnboundedReceiver<News>) {
    let mut exits = std::collections::BTreeMap::new();
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    let mut changed = false;
    loop {
        tokio::select! {
            Some((exit, ready, failure)) = news.recv() => {
                let kept = exits.entry(exit).or_insert((ready, 0.0, String::new()));
                kept.0 = ready;
                if let Some(failure) = failure {
                    (kept.1, kept.2) = (unix_seconds(), failure);
                }
                changed = true;
            }
            _ = ticks.tick(), if changed => {
                let lines: String = exits
                    .iter()
                    .filter(|(_, (_, at, _))| *at > 0.0)
                    .map(|(exit, (ready, at, failure))| {
                        json!({"exit": exit, "ready": ready, "at": at, "last": failure}).to_string() + "\n"
                    })
                    .collect();
                if let Err(error) = std::fs::write(&path, lines) {
                    eprintln!("{} {}: {error}", unix_seconds(), path.display());
                }
                changed = false;
            }
        }
    }
}

/// Counts one exit's sessions.
struct Seen {
    counts: Arc<Counts>,
    exit: usize,
    news: tokio::sync::mpsc::UnboundedSender<News>,
    ready: bool,
    /// Who calls it when it is ready.
    asker: tokio::sync::mpsc::UnboundedSender<usize>,
    own_index: usize,
    /// When it last went from waiting to trying, or back.
    since: Instant,
}

impl Seen {
    fn is_ready(&mut self, ready: bool) {
        if ready && !self.ready {
            self.counts.ready.fetch_add(1, Ordering::Relaxed);
            self.counts.connects.fetch_add(1, Ordering::Relaxed);
            let _ = self.asker.send(self.own_index);
        } else if !ready {
            self.counts.losses.fetch_add(1, Ordering::Relaxed);
            if self.ready {
                self.counts.ready.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.ready = ready;
        let _ = self.news.send((self.exit, ready, None));
    }

    fn note(&self, text: &str) {
        // Enough to count what is wrong, and an end to it.
        if self.counts.notes.fetch_add(1, Ordering::Relaxed) < 5_000 {
            eprintln!("{} exit {}: {text}", unix_seconds(), self.exit);
        }
        let _ = self
            .news
            .send((self.exit, self.ready, Some(text.to_owned())));
    }
}

impl supervisor::Observer for Seen {
    fn event(&mut self, event: supervisor::Event<'_>) {
        let spent = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(0);
        match event {
            supervisor::Event::Ready { .. } => {
                self.counts.joined.fetch_add(spent, Ordering::Relaxed);
                self.is_ready(true);
            }
            supervisor::Event::Reconnecting { .. } => {
                self.counts.waited.fetch_add(spent, Ordering::Relaxed);
                self.counts.attempts.fetch_add(1, Ordering::Relaxed);
                self.since = Instant::now();
            }
            supervisor::Event::Disconnected { code, message, .. } => {
                if !self.ready {
                    self.counts.failed.fetch_add(spent, Ordering::Relaxed);
                }
                self.since = Instant::now();
                self.note(&format!("{code}: {message}"));
                self.is_ready(false);
            }
            _ => {}
        }
    }
}

/// The connector's observer is shared, so it sends to the task that counts.
struct Told(tokio::sync::mpsc::UnboundedSender<Result<bool, String>>);

impl connector::Observer for Told {
    fn event(&self, event: &connector::Event) {
        let _ = match event {
            connector::Event::Connected { .. } => self.0.send(Ok(true)),
            connector::Event::Disconnected { .. } => self.0.send(Ok(false)),
            connector::Event::Rejected { code } => {
                let _ = self.0.send(Err(format!("rejected: {code:?}")));
                self.0.send(Ok(false))
            }
            _ => Ok(()),
        };
    }

    fn note(&self, text: &str) {
        let _ = self.0.send(Err(text.to_owned()));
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
    let ended = match exit {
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
                    .map_err(|error| format!("{error:?}"))
            }
            Err(error) => Err(error.to_string()),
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
            let (told, mut hears) = tokio::sync::mpsc::unbounded_channel();
            let running = connector::run(options, Arc::new(Told(told)), CancellationToken::new());
            tokio::pin!(running);
            loop {
                tokio::select! {
                    ended = &mut running => break ended,
                    Some(told) = hears.recv() => match told {
                        Ok(ready) => seen.is_ready(ready),
                        Err(text) => seen.note(&text),
                    },
                }
            }
        }
    };
    seen.counts.ended.fetch_add(1, Ordering::Relaxed);
    let ended = format!("ended for good: {ended:?}");
    eprintln!("{} exit {}: {ended}", unix_seconds(), seen.exit);
    let _ = seen.news.send((seen.exit, false, Some(ended)));
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let kind: Kind = arguments.get("kind", Kind::WebSocket)?;
    let (from, count) = (arguments.get("from", 0)?, arguments.get("count", 100)?);
    let rate: u32 = arguments.get("rate", 100)?;
    let fleet = arguments.fleet()?;
    let exits = arguments.exits(kind, from, count)?;
    let ca = std::fs::read(arguments.directory.join("device-server-ca.pem"))?;
    let counts = Arc::new(Counts::default());
    counts.clone().tell();
    let place = Arc::new((fleet, ca, arguments.directory.clone()));
    let mut ticks = tokio::time::interval(Duration::from_secs(1) / rate.max(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (news, heard) = tokio::sync::mpsc::unbounded_channel();
    let last: PathBuf = arguments.get("last", String::new())?.into();
    if !last.as_os_str().is_empty() {
        tokio::spawn(keep_last(last, heard));
    }
    let askers = crate::call::askers(arguments, &exits, &counts.answered)?;
    for (index, exit) in exits.into_iter().enumerate() {
        ticks.tick().await;
        let seen = Seen {
            counts: counts.clone(),
            exit: from + index,
            news: news.clone(),
            ready: false,
            asker: askers[index % askers.len()].clone(),
            own_index: index,
            since: Instant::now(),
        };
        tokio::spawn(hold(kind, exit, place.clone(), seen));
    }
    std::future::pending().await
}
