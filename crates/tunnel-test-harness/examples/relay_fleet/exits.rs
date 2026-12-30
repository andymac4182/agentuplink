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
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, ConnectionTransport,
    CredentialConfig, HttpProxyConfig, LocalExport, LocalExportKind, Readiness,
    connector::{self, ConnectorOptions},
    credentials::PinnedCredentials,
    http_forward::{HttpExport, HttpHandlers},
    supervisor::{
        self, OfflineStop, Resilience, StopChannel, SupervisorIpcMode, SupervisorOptions,
    },
};
use tunnel_http_forward::{
    Profile,
    proxy::{DEFAULT_REQUEST_BYTES, DEFAULT_RESPONSE_BYTES, policies},
};
use uuid::Uuid;

use crate::{Arguments, Exit, Failure, Fleet, Kind, origin};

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
    ca: &Arc<[u8]>,
    device: Uuid,
    (certificate, key): (String, String),
) -> Result<ConnectConfig, Failure> {
    // Hand the key buffer to the SDK's wiping owner. Drop the input chain
    // after pinning instead of keeping both copies throughout the session.
    let pinned = PinnedCredentials::from_pem_with_shared_ca(
        certificate.as_bytes(),
        key.into_bytes(),
        Arc::clone(ca),
    )
    .map_err(|error| error.to_string())?;
    Ok(ConnectConfig {
        device_id: device.to_string(),
        relay_url: format!("wss://127.0.0.1:{}/v1/tunnel/control", fleet.device_port),
        credentials: CredentialConfig {
            pinned: Some(pinned),
            ..Default::default()
        },
        // ConnectConfig's default echo service is not part of this fleet.
        exports: Default::default(),
        connection: ConnectionConfig {
            transport: match kind {
                Kind::Masque => ConnectionTransport::Masque,
                Kind::MasqueH2 => ConnectionTransport::MasqueH2,
                Kind::WebSocket | Kind::T3 => ConnectionTransport::WebSocket,
            },
            ..Default::default()
        },
        ..Default::default()
    })
}

/// The operator's export map reserves space for several large service
/// descriptions. An embedded exit needs it only while connecting.
fn exporting(mut config: ConnectConfig, service: Uuid, port: Option<u16>) -> ConnectConfig {
    config.exports.insert(
        service.to_string(),
        LocalExport {
            kind: LocalExportKind::HttpForward,
            proxy: port.map(|port| HttpProxyConfig {
                upstream: format!("http://127.0.0.1:{port}"),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    config
}

fn supervised(config: ConnectConfig) -> SupervisorOptions {
    SupervisorOptions {
        config,
        reconnect: true,
        cua_opt_in: false,
        ipc: SupervisorIpcMode::Disabled,
        offline_stop: OfflineStop::Ordered,
        owner_busy_startup_grace: true,
        resilience: Resilience::Unattended,
        reconnect_now: Default::default(),
    }
}

/// The CLI supervisor supplies its own proxy handlers. An embedding host
/// registers its handler on every connection and observes readiness itself.
async fn embedded(
    config: ConnectConfig,
    service: Uuid,
    export: HttpExport,
    seen: &mut Seen,
) -> Result<(), String> {
    let initial = Duration::from_millis(config.reconnect.initial_delay_ms);
    let maximum = Duration::from_millis(config.reconnect.max_delay_ms);
    let mut delay = initial;
    loop {
        // Keep the handshake state out of the long-lived readiness wait.
        let session = Box::pin(async {
            let handlers = HttpHandlers::new().with_export(service.to_string(), export.clone());
            let options = ConnectOptions::new(exporting(config.clone(), service, None));
            let mut connection =
                tunnel_exit_node::connect_with_http_handlers(options, handlers).await?;
            connection.wait_ready().await?;
            Ok::<_, ClientError>(connection)
        })
        .await;
        let wait = match session {
            Ok(connection) => {
                seen.is_ready(true);
                let mut readiness = connection.readiness();
                if let Ok(state) = readiness
                    .wait_for(|s| matches!(s, Readiness::Closed { .. }))
                    .await
                    && let Readiness::Closed { reason } = &*state
                {
                    seen.note(reason);
                }
                delay = initial;
                initial
            }
            Err(error) => {
                seen.note(&error.to_string());
                if !error.retryable() && !matches!(error, ClientError::OwnerBusy) {
                    return Err(error.to_string());
                }
                let wait = error.retry_after().unwrap_or_default().max(delay);
                delay = (delay * 2).min(maximum);
                wait
            }
        };
        seen.is_ready(false);
        tokio::time::sleep(wait).await;
    }
}

// Box the two other hosts' futures only on their own paths. An embedded
// exit would otherwise reserve space for the largest of all three hosts.
async fn hold(
    kind: Kind,
    exit: Exit,
    place: Arc<(Fleet, Arc<[u8]>, PathBuf)>,
    mut seen: Seen,
    profile: Option<Arc<Profile>>,
) {
    let (fleet, ca, directory) = &*place;
    let ended = match exit {
        Exit::Own {
            device,
            service,
            certificate,
            key,
        } => match own(kind, fleet, ca, device, (certificate, key)) {
            Ok(config) => {
                if let Some(profile) = profile {
                    let export = origin::embedded(profile, format!("{device}.{service}"));
                    embedded(config, service, export, &mut seen).await
                } else {
                    let options = supervised(exporting(config, service, Some(fleet.origin_port)));
                    let (_running, mut stop) = StopChannel::new();
                    Box::pin(supervisor::run(options, &mut stop, &mut seen))
                        .await
                        .map_err(|error| format!("{error:?}"))
                }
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
            let mut running = Box::pin(connector::run(
                options,
                Arc::new(Told(told)),
                CancellationToken::new(),
            ));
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
    let kind: Kind = arguments.get("kind", Kind::WebSocket)?;
    let profile = if arguments.get("embedded", false)? {
        if kind == Kind::T3 {
            return Err("embedded handlers require private exits".into());
        }
        Some(Arc::new(policies(
            DEFAULT_REQUEST_BYTES,
            DEFAULT_RESPONSE_BYTES,
        )?))
    } else {
        None
    };
    let (from, count) = (arguments.get("from", 0)?, arguments.get("count", 100)?);
    let rate: u32 = arguments.get("rate", 100)?;
    let fleet = arguments.fleet()?;
    let exits = arguments.exits(kind, from, count)?;
    let ca: Arc<[u8]> = std::fs::read(arguments.directory.join("device-server-ca.pem"))?.into();
    let counts = Arc::new(Counts::default());
    counts.clone().tell();
    let place = Arc::new((fleet, ca, arguments.directory.clone()));
    let mut ticks = tokio::time::interval(Duration::from_secs(1) / rate.max(1));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    for exit in exits {
        let exit = exit?;
        ticks.tick().await;
        let seen = Seen {
            counts: counts.clone(),
            ready: false,
        };
        tokio::spawn(hold(kind, exit, place.clone(), seen, profile.clone()));
    }
    std::future::pending().await
}
