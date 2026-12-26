//! A device that joined its relay by itself and serves one loopback address
//! (docs/public-services.md).
//!
//! It makes its own key, joins with a connector token, holds one session and
//! joins again whenever that ends.  Another program can run it and read
//! [`Event`]s; nothing it prints for people has a meaning.

mod allow;
mod approval;
mod connect;
mod event;
mod forward;
mod handler;
mod join;
mod key;
mod proxy;
mod sealed;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tunnel_connector::{
    ConnectorConfiguration, ConnectorToken, LoopbackOrigin, bridge_config, certificate_pem, profile,
};

pub use allow::{Rule, Rules};
pub use approval::{Asked, Request, ask, leave};
pub use event::{Disconnect, Event, Observer, PROTOCOL, Rejection};
pub use forward::{Connection, Datagrams, ForwardError, ForwardOptions, Forwarder, SignIn};
pub use sealed::Sealing;

use crate::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, CredentialConfig, DeviceAuth,
    LimitsConfig, LocalExport, LocalExportKind, Readiness,
    credentials::PinnedCredentials,
    http_forward::{HttpExport, HttpHandlers},
};
use join::JoinError;
use key::DeviceKey;

const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Between attempts with a token the relay rejected.
const REJECTED_DELAY: Duration = Duration::from_secs(60);
/// The most between attempts while the relay says that this device is still
/// connected, and for how long after a session of this process that is
/// believed.  A relay that was lost keeps its claim for up to 30 seconds more,
/// and whoever waits twice as long each time is told of its end up to half a
/// minute late.  Shorter than this makes thousands of devices that lost one
/// relay ask the others more often than it brings them back sooner.
const BUSY_MAX: Duration = Duration::from_secs(10);
const BUSY_FOR: Duration = Duration::from_secs(60);
/// A session this old resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(30);
const STOP_BUDGET: Duration = Duration::from_secs(4);
const HEARTBEAT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct ConnectorOptions {
    /// An encoded [`ConnectorToken`].
    pub token: String,
    /// Where the device's key is kept.
    pub state_dir: PathBuf,
    /// PEM trusted besides the public CAs.  As in Node, a file that cannot
    /// be read is only worth a note.
    pub extra_ca_file: Option<PathBuf>,
    /// An HTTP proxy, `http://host:port`, to reach the relay through.
    pub proxy: Option<String>,
    /// What may be opened through this device ([`Rules`]).  It is read again
    /// while the connector runs, and may come to be later.
    pub allow_file: Option<PathBuf>,
    /// Take connections that the relay cannot read.  `None` leaves all as it
    /// is without them.
    pub sealing: Option<Sealing>,
}

/// What the session, the heartbeat and the streams see of each other.
struct Shared {
    observer: Arc<dyn Observer>,
    connected: watch::Sender<bool>,
    origin: watch::Sender<Option<LoopbackOrigin>>,
    rules: watch::Sender<Rules>,
    /// For connections that people open through this device.
    places: Arc<Semaphore>,
    sealed: Option<sealed::Sealed>,
}

/// The public CAs as one PEM bundle.
fn public_ca_pem() -> String {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|root| certificate_pem(root.as_ref()))
        .collect()
}

/// The CAs a relay's certificate may come from, as PEM and ready for use.
async fn trusted(
    extra: Option<&Path>,
    observer: &dyn Observer,
) -> Result<(Vec<u8>, Arc<rustls::ClientConfig>), String> {
    let mut pem = public_ca_pem().into_bytes();
    if let Some(path) = extra {
        match tokio::fs::read(path).await {
            Ok(extra) => {
                pem.push(b'\n');
                pem.extend(extra);
            }
            Err(error) => observer.note(&format!("{}: {error}", path.display())),
        }
    }
    let tls =
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&pem, &[b"http/1.1"])
            .map_err(|error| format!("trusted CAs: {error}"))?;
    Ok((pem, tls))
}

/// The proxy's host and port.
fn through(proxy: Option<&String>) -> Result<Option<(String, u16)>, String> {
    let connection = ConnectionConfig {
        proxy: proxy.cloned(),
        ..ConnectionConfig::default()
    };
    connection
        .proxy_address()
        .map_err(|error| error.to_string())
}

/// Serve until `stop`.  Whatever goes wrong on the way to the relay is
/// reported and tried again.
///
/// # Errors
/// A key or trusted CAs that cannot be used.
pub async fn run(
    options: ConnectorOptions,
    observer: Arc<dyn Observer>,
    stop: CancellationToken,
) -> Result<(), String> {
    observer.event(&Event::Started {
        protocol: PROTOCOL,
        version: env!("CARGO_PKG_VERSION"),
    });
    let sealed = match options.sealing {
        Some(sealing) => {
            Some(sealed::Sealed::open(sealing, &options.state_dir, observer.clone()).await?)
        }
        None => None,
    };
    let shared = Arc::new(Shared {
        sealed,
        observer,
        connected: watch::Sender::new(false),
        origin: watch::Sender::new(None),
        rules: watch::Sender::new(Rules::default()),
        places: Arc::new(Semaphore::new(connect::MOST)),
    });
    let rules = async {
        if let Some(path) = &options.allow_file {
            allow::follow(path, &shared.rules, |text| shared.observer.note(text)).await;
        }
        std::future::pending::<()>().await;
    };
    let serve = serve(&options, &shared, &stop);
    tokio::select! {
        served = serve => served,
        () = beat(&shared) => Ok(()),
        () = rules => Ok(()),
    }
}

async fn beat(shared: &Shared) {
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    loop {
        ticks.tick().await;
        let connected = *shared.connected.borrow();
        shared.observer.event(&Event::Heartbeat { connected });
    }
}

async fn serve(
    options: &ConnectorOptions,
    shared: &Arc<Shared>,
    stop: &CancellationToken,
) -> Result<(), String> {
    let Ok(token) = ConnectorToken::decode(&options.token) else {
        // Of another program, or cut short.  Only its giver can help.
        let code = Rejection::TokenUnknown;
        shared.observer.event(&Event::Rejected { code });
        stop.cancelled().await;
        return Ok(());
    };
    let (ca_pem, tls) = trusted(options.extra_ca_file.as_deref(), &*shared.observer).await?;
    let (directory, device) = (options.state_dir.clone(), token.tunnel_id);
    let key = tokio::task::spawn_blocking(move || key::load_or_create(&directory, device))
        .await
        .map_err(|error| error.to_string())??;
    let connector = Connector {
        token,
        key,
        ca_pem,
        tls,
        proxy: options.proxy.clone(),
    };

    let mut backoff = BACKOFF_BASE;
    // When this process last had a session.
    let mut had_one: Option<Instant> = None;
    while !stop.is_cancelled() {
        let started = Instant::now();
        let ended = connector.one_session(shared, stop).await;
        if shared.connected.send_replace(false) {
            had_one = Some(Instant::now());
        }
        if stop.is_cancelled() {
            break;
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF_BASE;
        }
        let delay = match ended {
            Ended::Rejected(code) => {
                shared.observer.event(&Event::Rejected { code });
                jittered(REJECTED_DELAY)
            }
            Ended::Disconnected(code, detail, busy) => {
                let delay = jittered(wait(backoff, busy, had_one.map(|it| it.elapsed())));
                backoff = (backoff * 2).min(BACKOFF_MAX);
                shared.observer.note(&detail);
                shared.observer.event(&Event::Disconnected {
                    code,
                    retry_in_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                });
                delay
            }
        };
        tokio::select! {
            () = stop.cancelled() => {}
            () = tokio::time::sleep(delay) => {}
        }
    }
    Ok(())
}

/// How long to wait at most, `since` this process had a session, if it did.
fn wait(backoff: Duration, busy: bool, since: Option<Duration>) -> Duration {
    if busy && since.is_some_and(|since| since < BUSY_FOR) {
        backoff.min(BUSY_MAX)
    } else {
        backoff
    }
}

/// Between half and the whole of `delay`, so connectors that lost one relay
/// together do not return together.
fn jittered(delay: Duration) -> Duration {
    let random = uuid::Uuid::new_v4().as_bytes()[0];
    delay / 2 + (delay / 2).mul_f64(f64::from(random) / 255.0)
}

enum Ended {
    Rejected(Rejection),
    /// The last says whether the relay refused the device as still connected.
    Disconnected(Disconnect, String, bool),
}

fn failed(error: impl std::fmt::Display) -> Ended {
    Ended::Disconnected(Disconnect::SessionFailed, error.to_string(), false)
}

fn refused(error: ClientError) -> Ended {
    let busy = matches!(error, ClientError::OwnerBusy);
    Ended::Disconnected(Disconnect::SessionFailed, error.to_string(), busy)
}

struct Connector {
    token: ConnectorToken,
    key: DeviceKey,
    ca_pem: Vec<u8>,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<String>,
}

impl Connector {
    async fn one_session(&self, shared: &Arc<Shared>, stop: &CancellationToken) -> Ended {
        match self.session(shared, stop).await {
            Ok(()) => {
                Ended::Disconnected(Disconnect::SessionEnded, "the session ended".into(), false)
            }
            Err(ended) => ended,
        }
    }

    async fn session(&self, shared: &Arc<Shared>, stop: &CancellationToken) -> Result<(), Ended> {
        let connection = ConnectionConfig {
            device_auth: DeviceAuth::KeyProof,
            proxy: self.proxy.clone(),
            ..ConnectionConfig::default()
        };
        let through = connection.proxy_address().map_err(failed)?;
        let joined = tokio::select! {
            () = stop.cancelled() => return Ok(()),
            joined = join::join(&self.token, &self.key.request, self.tls.clone(), through.clone()) => joined,
        };
        let configuration = joined.map_err(|error| match error {
            JoinError::Rejected(code) => Ended::Rejected(code),
            JoinError::Unavailable(detail) => {
                Ended::Disconnected(Disconnect::RelayUnavailable, detail, false)
            }
        })?;
        shared.origin.send_replace(Some(configuration.origin));
        if let Some(sealed) = &shared.sealed {
            sealed.at(&configuration.hostname).await.map_err(failed)?;
        }
        let mut options = ConnectOptions::new(self.config(&configuration, connection)?);
        options.cancellation = stop.child_token();
        let export = HttpExport {
            profile: Arc::new(profile().map_err(|_| failed("stream profile"))?),
            config: bridge_config().map_err(|_| failed("stream limits"))?,
            handler: {
                let shared = shared.clone();
                Arc::new(move |request| handler::handle(shared.clone(), request))
            },
        };
        let mut handlers =
            HttpHandlers::new().with_export(configuration.service_id.to_string(), export);
        if let Some(service) = &configuration.http_proxy {
            let export = proxy::export(shared.clone(), &configuration.hostname, &service.options)
                .map_err(failed)?;
            handlers = handlers.with_export(service.service_id.to_string(), export);
        }
        let mut connection = crate::connect_with_http_handlers(options, handlers)
            .await
            .map_err(refused)?;
        tokio::select! {
            () = stop.cancelled() => {
                let _ = tokio::time::timeout(STOP_BUDGET, connection.stop()).await;
                return Ok(());
            }
            ready = connection.wait_ready() => ready.map_err(refused)?,
        };
        shared.connected.send_replace(true);
        // The relay may have moved it since the device joined.
        let origin = shared.origin.borrow().unwrap_or(configuration.origin);
        shared.observer.event(&Event::Connected {
            hostname: configuration.hostname,
            origin: origin.url(),
        });

        let telling = self.tell_door(shared, through);
        let mut telling = std::pin::pin!(telling);
        let mut readiness = connection.readiness();
        loop {
            if let Readiness::Closed { reason } = &*readiness.borrow_and_update() {
                // The one place this is known: the relay only sees the socket go.
                return Err(Ended::Disconnected(
                    Disconnect::SessionEnded,
                    format!("the session ended: {reason}"),
                    false,
                ));
            }
            tokio::select! {
                () = stop.cancelled() => {
                    let _ = tokio::time::timeout(STOP_BUDGET, connection.stop()).await;
                    return Ok(());
                }
                changed = readiness.changed() => if changed.is_err() { return Ok(()) },
                () = &mut telling => {}
            }
        }
    }

    /// Keep the relay told what to know this machine's tickets by, for as long
    /// as it is polled.  Without that apps come in as ever, but for
    /// when strangers have all places.
    async fn tell_door(&self, shared: &Shared, through: Option<(String, u16)>) {
        let Some(sealed) = &shared.sealed else {
            return std::future::pending().await;
        };
        let mut told = None;
        loop {
            let door = sealed.door_to_tell(told.as_ref()).await;
            let telling = join::tell_door(&self.token, &door, self.tls.clone(), through.clone());
            match telling.await {
                Ok(()) => told = Some((door, Instant::now())),
                Err(_) => tokio::time::sleep(sealed::TRY_AGAIN).await,
            }
        }
    }

    fn config(
        &self,
        configuration: &ConnectorConfiguration,
        connection: ConnectionConfig,
    ) -> Result<ConnectConfig, Ended> {
        let pinned = PinnedCredentials::from_pem(
            configuration.certificate_pem.as_bytes(),
            self.key.pem.as_bytes(),
            &self.ca_pem,
        )
        .map_err(failed)?;
        let config = ConnectConfig {
            device_id: configuration.device_id.to_string(),
            relay_url: configuration.control_url.clone(),
            credentials: CredentialConfig {
                pinned: Some(pinned),
                ..CredentialConfig::default()
            },
            exports: std::iter::once((configuration.service_id, None))
                .chain(configuration.http_proxy.as_ref().map(|service| {
                    let proxy = proxy::config(
                        configuration.origin,
                        &configuration.hostname,
                        &service.options,
                    );
                    (service.service_id, Some(proxy))
                }))
                .map(|(service_id, proxy)| {
                    let export = LocalExport {
                        kind: LocalExportKind::HttpForward,
                        device_canary: None,
                        mcp: None,
                        acp: None,
                        cua: None,
                        fs: None,
                        proxy,
                    };
                    (service_id.to_string(), export)
                })
                .collect(),
            connection,
            limits: LimitsConfig::distant(),
            ..ConnectConfig::default()
        };
        config.validate().map_err(failed)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_ca_bundle_is_one_the_device_library_accepts() {
        let bundle = public_ca_pem();
        // `PinnedCredentials` refuses more than 256 KiB.
        assert!(bundle.len() < 256 * 1024, "{} bytes", bundle.len());
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
            bundle.as_bytes(),
            &[b"http/1.1"],
        )
        .expect("public CAs");
    }

    /// The attempts in each of the first two minutes after `since`, when all
    /// waits are the shortest or the longest that the jitter gives.
    fn attempts(busy: bool, had_one: bool, shortest: bool) -> [usize; 2] {
        let (mut at, mut backoff) = (Duration::ZERO, BACKOFF_BASE);
        let mut minutes = [0; 2];
        while let Some(minute) = minutes.get_mut(at.as_secs() as usize / 60) {
            *minute += 1;
            let most = wait(backoff, busy, had_one.then_some(at));
            at += if shortest { most / 2 } else { most };
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
        minutes
    }

    #[test]
    fn a_lost_relays_claim_is_asked_about_often_and_not_for_ever() {
        // As ever: a start while another process or relay has the device, and
        // whatever else is wrong.
        for (busy, had_one) in [(true, false), (false, true), (false, false)] {
            assert_eq!(attempts(busy, had_one, false), [6, 2]);
            assert_eq!(attempts(busy, had_one, true), [8, 4]);
        }
        // After a session of its own, and for a minute only.
        assert_eq!(attempts(true, true, false), [9, 2]);
        assert_eq!(attempts(true, true, true), [15, 4]);
        assert!(matches!(
            refused(ClientError::OwnerBusy),
            Ended::Disconnected(Disconnect::SessionFailed, _, true)
        ));
    }

    #[test]
    fn the_profile_identifier_is_one_a_relay_accepts() {
        use tunnel_connector::PROFILE_ID;
        assert!(PROFILE_ID.len() <= 64);
        assert!(
            PROFILE_ID
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        );
    }
}
