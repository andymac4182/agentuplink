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
                    })
                );
            }
        });
    }
}

/// Counts one exit's sessions.
struct Seen {
    counts: Arc<Counts>,
    ready: bool,
}

impl Seen {
    fn is_ready(&mut self, ready: bool) {
        if ready && !self.ready {
            self.counts.ready.fetch_add(1, Ordering::Relaxed);
            self.counts.connects.fetch_add(1, Ordering::Relaxed);
        } else if !ready {
            self.counts.losses.fetch_add(1, Ordering::Relaxed);
            if self.ready {
                self.counts.ready.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.ready = ready;
    }

    fn note(&self, text: &str) {
        // Enough to count what is wrong, and an end to it.
        if self.counts.notes.fetch_add(1, Ordering::Relaxed) < 5_000 {
            eprintln!("exit: {text}");
        }
    }
}

impl supervisor::Observer for Seen {
    fn event(&mut self, event: supervisor::Event<'_>) {
        match event {
            supervisor::Event::Ready { .. } => self.is_ready(true),
            supervisor::Event::Disconnected { code, message, .. } => {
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
    verify_posts: bool,
) -> Result<SupervisorOptions, Failure> {
    let pinned = PinnedCredentials::from_pem(certificate.as_bytes(), key.as_bytes(), ca)
        .map_err(|error| error.to_string())?;
    let config = ConnectConfig {
        device_id: device.to_string(),
        relay_url: format!("wss://127.0.0.1:{}/v1/tunnel/control", fleet.device_port),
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
                proxy: Some(private_proxy(
                    fleet.origin_port,
                    device,
                    service,
                    verify_posts,
                )),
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

pub(super) fn private_proxy(
    port: u16,
    device: Uuid,
    service: Uuid,
    verify_posts: bool,
) -> HttpProxyConfig {
    HttpProxyConfig {
        upstream: format!("http://127.0.0.1:{port}"),
        host_header: verify_posts.then(|| crate::post::private_host(device, service)),
        ..Default::default()
    }
}

async fn hold(
    kind: Kind,
    exit: Exit,
    place: Arc<(Fleet, Vec<u8>, PathBuf)>,
    mut seen: Seen,
    verify_posts: bool,
) {
    let (fleet, ca, directory) = &*place;
    let ended = match exit {
        Exit::Own {
            device,
            service,
            certificate,
            key,
        } => match own(
            kind,
            fleet,
            ca,
            (device, service),
            (&certificate, &key),
            verify_posts,
        ) {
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
    eprintln!("exit: ended for good: {ended:?}");
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let verify_posts = arguments.verify_posts;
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
    for exit in exits {
        ticks.tick().await;
        let seen = Seen {
            counts: counts.clone(),
            ready: false,
        };
        tokio::spawn(hold(kind, exit, place.clone(), seen, verify_posts));
    }
    std::future::pending().await
}
