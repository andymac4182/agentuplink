//! A device that joined its relay by itself and serves one loopback address
//! (docs/public-services.md).
//!
//! It makes its own key, joins with a connector token, holds one session and
//! joins again whenever that ends.  Another program can run it and read
//! [`Event`]s; nothing it prints for people has a meaning.

mod approval;
mod direct;
mod event;
mod forward;
mod handler;
mod join;
mod key;
mod on_request;
mod proxy;
mod sealed;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tunnel_connector::{
    ConnectorConfiguration, ConnectorToken, LoopbackOrigin, bridge_config, certificate_pem, profile,
};

pub use crate::connect::{Rule, Rules};
pub use approval::{Asked, Request, ask, leave};
pub use direct::{Direct, From};
pub use event::{Disconnect, Event, Observer, PROTOCOL, Rejection};
pub use forward::{Connection, Datagrams, ForwardError, ForwardOptions, Forwarder, SignIn};
pub use sealed::Sealing;

use crate::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, CredentialConfig, DeviceAuth,
    HttpProxyConfig, LimitsConfig, LocalExport, LocalExportKind, Readiness,
    connect::{Opener, Places, follow},
    credentials::PinnedCredentials,
    http_forward::{HttpExport, HttpHandlers},
};
use join::JoinError;
use key::DeviceKey;

const BACKOFF_BASE: Duration = Duration::from_secs(1);
/// The first try after a session that was served comes at any time up to this.
/// All machines of a relay that went away lose it in the same moment, and with
/// [`BACKOFF_BASE`] all of them were back within half a second: of 2,000 behind
/// one address most were turned away.  One machine waits 1.5 s on average.
const FIRST_SPREAD: Duration = Duration::from_secs(3);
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
/// See [`Waits`].
const SOON: Duration = Duration::from_secs(60);
const SOON_MAX: Duration = Duration::from_secs(8);
/// A session this old has worked.
const WORKED: Duration = crate::supervisor::WORKED;
/// A session this old is no part of a row of short ones.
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

/// Whether an approved app can request a temporary listener by the relay.
/// Separate from [`Direct`] so every existing socket address stays fixed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DirectRequests {
    #[default]
    Off,
    On,
    /// Restrict the paired fixture to IPv4 loopback without discovery.
    #[cfg(feature = "test-hooks")]
    Loopback,
}

/// What the session, the heartbeat and the streams see of each other.
struct Shared {
    observer: Arc<dyn Observer>,
    connected: watch::Sender<bool>,
    origin: watch::Sender<Option<LoopbackOrigin>>,
    /// For connections that people open through this device.
    opener: Arc<Opener>,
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
    run_with_direct_requests(options, observer, stop, DirectRequests::Off).await
}

/// Like [`run`], with an explicit choice about temporary listeners.
///
/// # Errors
/// As for [`run`]. Temporary listeners require sealing and cannot be
/// combined with a fixed listener.
pub async fn run_with_direct_requests(
    options: ConnectorOptions,
    observer: Arc<dyn Observer>,
    stop: CancellationToken,
    requests: DirectRequests,
) -> Result<(), String> {
    if requests != DirectRequests::Off
        && !matches!(&options.sealing, Some(Sealing { direct: None, .. }))
    {
        return Err("direct requests need sealing without a fixed listener".into());
    }
    observer.event(&Event::Started {
        protocol: PROTOCOL,
        version: env!("CARGO_PKG_VERSION"),
    });
    let sealed = match options.sealing.clone() {
        Some(sealing) => {
            Some(sealed::Sealed::open(sealing, &options.state_dir, observer.clone()).await?)
        }
        None => None,
    };
    let (allowed, rules) = watch::channel(Rules::default());
    let mut opener = Opener::new(rules, Places::default(), {
        let observer = observer.clone();
        move |text| observer.note(text)
    });
    // The relay says who asks for a connection, and can read what they send.
    opener.closed = sealed.as_ref().is_some_and(sealed::Sealed::only);
    let opener = Arc::new(opener);
    let shared = Arc::new(Shared {
        sealed,
        observer,
        connected: watch::Sender::new(false),
        origin: watch::Sender::new(None),
        opener,
    });
    let rules = async {
        if let Some(path) = &options.allow_file {
            follow(path, &allowed, |text| shared.observer.note(text)).await;
        }
        std::future::pending::<()>().await;
    };
    let serve = serve(&options, &shared, &stop);
    let direct = async {
        match &shared.sealed {
            Some(sealed) => sealed.serve_directly(&*shared.observer, requests).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        served = serve => served,
        () = direct => Ok(()),
        () = beat(&shared) => Ok(()),
        () = rules => Ok(()),
    }
}

/// Serve only connections that come to this machine itself, with no relay at
/// all, until `stop`.
///
/// # Errors
/// A key or a directory that cannot be used, or no address to listen at.
pub async fn run_directly(
    sealing: Sealing,
    state_dir: &Path,
    observer: Arc<dyn Observer>,
    stop: CancellationToken,
) -> Result<(), String> {
    if sealing.direct.is_none() {
        return Err("there is no address to listen at".into());
    }
    let sealed = sealed::Sealed::open(sealing, state_dir, observer.clone()).await?;
    tokio::select! {
        () = stop.cancelled() => Ok(()),
        () = sealed.serve_directly(&*observer, DirectRequests::Off) => Ok(()),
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

    let mut waits = Waits::default();
    // When this process last had a session.
    let mut had_one: Option<Instant> = None;
    while !stop.is_cancelled() {
        let mut connected = None;
        let ended = connector.one_session(shared, &mut connected, stop).await;
        shared.connected.send_replace(false);
        let served = connected.map(|since| since.elapsed());
        if served.is_some() {
            had_one = Some(Instant::now());
        }
        if stop.is_cancelled() {
            break;
        }
        let delay = match ended {
            Ended::Rejected(code) => {
                shared.observer.event(&Event::Rejected { code });
                jittered(REJECTED_DELAY)
            }
            Ended::Disconnected(code, detail, busy) => {
                let planned = cfg!(feature = "rolling-update") && served.is_some();
                let let_go = planned && detail.contains(crate::RELAY_LET_GO_SCOPE);
                if let_go || (planned && detail.contains(crate::RELAY_STOPPING_SCOPE)) {
                    waits.relay_stopped();
                }
                let most = wait(BACKOFF_MAX, busy, had_one.map(|it| it.elapsed()));
                let mut delay = waits.pause(served, most, Instant::now());
                if let_go {
                    // The relay spreads those itself (M7-C268).
                    delay = crate::LET_GO_SPREAD.mul_f64(f64::from(random_byte()) / 255.0);
                }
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
    delay / 2 + (delay / 2).mul_f64(f64::from(random_byte()) / 255.0)
}

fn random_byte() -> u8 {
    uuid::Uuid::new_v4().as_bytes()[0]
}

/// How long to wait after each try.  Tries that fail in a row wait longer and
/// longer, and so do sessions that end soon in a row, each for itself: a relay
/// that serves again owes nothing to the time when it did not (M6-C913).
///
/// A relay whose session worked until just now is likely to be back soon, and
/// busy with everyone else.  For [`SOON`] after it a failure waits no longer
/// than [`SOON_MAX`], and from then on the longest wait (M6-C937).
struct Waits {
    failed: Duration,
    soon_until: Option<Instant>,
    ended_soon: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            failed: BACKOFF_BASE,
            soon_until: None,
            ended_soon: BACKOFF_BASE,
        }
    }
}

impl Waits {
    /// The same as [`Self::next`], so spread that a fleet does not come back
    /// all at once, and `most` at most.
    fn pause(&mut self, served: Option<Duration>, most: Duration, now: Instant) -> Duration {
        match self.next(served, now) {
            BACKOFF_BASE if served.is_some() => {
                FIRST_SPREAD.mul_f64(f64::from(random_byte()) / 255.0)
            }
            wait => jittered(wait.min(most)),
        }
    }

    /// The relay said that it stops in order, which says nothing about the
    /// next one (M7-C265).
    fn relay_stopped(&mut self) {
        self.ended_soon = BACKOFF_BASE;
    }

    /// After a try whose session served for `served`, if it came to one.
    fn next(&mut self, served: Option<Duration>, now: Instant) -> Duration {
        let wait = match served {
            None => {
                match self.soon_until {
                    Some(until) if now < until => self.failed = self.failed.min(SOON_MAX),
                    Some(_) => {
                        self.soon_until = None;
                        self.failed = BACKOFF_MAX;
                    }
                    None => {}
                }
                &mut self.failed
            }
            Some(served) => {
                if served >= WORKED {
                    self.failed = BACKOFF_BASE;
                    self.soon_until = Some(now + SOON);
                }
                if served >= STABLE_SESSION {
                    self.ended_soon = BACKOFF_BASE;
                }
                &mut self.ended_soon
            }
        };
        std::mem::replace(wait, (*wait * 2).min(BACKOFF_MAX))
    }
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
    /// Sets `connected` to when the relay began to serve it.
    async fn one_session(
        &self,
        shared: &Arc<Shared>,
        connected: &mut Option<Instant>,
        stop: &CancellationToken,
    ) -> Ended {
        match self.session(shared, connected, stop).await {
            Ok(()) => {
                Ended::Disconnected(Disconnect::SessionEnded, "the session ended".into(), false)
            }
            Err(ended) => ended,
        }
    }

    async fn session(
        &self,
        shared: &Arc<Shared>,
        connected: &mut Option<Instant>,
        stop: &CancellationToken,
    ) -> Result<(), Ended> {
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
        if let Some(service) = &configuration.connect {
            let export = shared.opener.clone().export().map_err(failed)?;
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
        *connected = Some(Instant::now());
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
                .chain(configuration.connect.as_ref().map(|service| {
                    let proxy = HttpProxyConfig {
                        options: service.options.clone(),
                        ..HttpProxyConfig::default()
                    };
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
    fn a_relay_that_stops_in_order_holds_up_no_return() {
        let mut waits = Waits::default();
        let served = Some(Duration::from_secs(5));
        for _ in 0..4 {
            waits.relay_stopped();
            assert_eq!(waits.next(served, Instant::now()), BACKOFF_BASE);
        }
        // Any other end soon after is one of a row again.
        assert_eq!(waits.next(served, Instant::now()), 2 * BACKOFF_BASE);
    }

    #[test]
    fn an_old_outage_does_not_hold_up_the_next_return() {
        let (mut waits, now) = (Waits::default(), Instant::now());
        let outage: Vec<_> = (0..8).map(|_| waits.next(None, now).as_secs()).collect();
        assert_eq!(outage, [1, 2, 4, 8, 16, 30, 30, 30]);
        // It is served again, and five seconds later there is a short break.
        let served = Some(Duration::from_secs(5));
        assert_eq!(waits.next(served, now), BACKOFF_BASE);
        assert_eq!(waits.next(None, now), BACKOFF_BASE);
        // Sessions that keep ending soon still wait longer each time.
        let soon: Vec<_> = (0..5).map(|_| waits.next(served, now).as_secs()).collect();
        assert_eq!(soon, [2, 4, 8, 16, 30]);
        assert_eq!(waits.next(Some(STABLE_SESSION), now), BACKOFF_BASE);
    }

    /// The last few of a fleet had been turned away four times by the relay
    /// that all came back to, and then waited up to 16 s although it had room.
    #[test]
    fn a_machine_stays_near_a_relay_that_has_just_served_it() {
        let after = |served| {
            let (mut waits, mut now) = (Waits::default(), Instant::now());
            waits.next(Some(served), now);
            let mut waited = Vec::new();
            for _ in 0..12 {
                let wait = waits.next(None, now);
                waited.push(wait.as_secs());
                now += wait;
            }
            waited
        };
        assert_eq!(after(WORKED), [1, 2, 4, 8, 8, 8, 8, 8, 8, 8, 30, 30]);
        // One that dropped it at once has not served it.
        let dropped = after(WORKED / 2);
        assert_eq!(dropped, [1, 2, 4, 8, 16, 30, 30, 30, 30, 30, 30, 30]);
    }

    /// 20,000 machines lose a relay that then stays full for ten minutes.
    /// Once the first minute is over they try no more often than they would
    /// have with waits that only double.
    #[test]
    fn a_relay_that_stays_full_gets_no_more_tries_after_the_first_minute() {
        let tries = |doubling: bool| {
            let mut minutes = [0_u32; 10];
            for _ in 0..20_000 {
                let (mut waits, start) = (Waits::default(), Instant::now());
                let mut at = waits.pause(Some(STABLE_SESSION), BACKOFF_MAX, start);
                if doubling {
                    waits.soon_until = None;
                }
                // The last short wait may begin when the minute ends.
                let minute = |at: Duration| Some(at.checked_sub(SOON + SOON_MAX)?.as_secs() / 60);
                while minute(at) < Some(10) {
                    if let Some(minute) = minute(at) {
                        minutes[minute as usize] += 1;
                    }
                    at += waits.pause(None, BACKOFF_MAX, start + at);
                }
            }
            minutes
        };
        let (new, doubling) = (tries(false), tries(true));
        for (new, doubling) in new.iter().zip(doubling) {
            assert!(
                f64::from(*new) < 1.03 * f64::from(doubling),
                "{new} {doubling}"
            );
        }
    }

    /// 20,000 machines at a relay that turns them all away, and at one that
    /// lets them in and drops them after a second.
    #[test]
    fn a_fleet_does_not_knock_all_at_once_on_a_relay_that_keeps_failing() {
        for served in [None, Some(Duration::from_secs(1))] {
            let mut knocks = vec![0_u32; 300];
            for _ in 0..20_000 {
                let (mut waits, start) = (Waits::default(), Instant::now());
                let mut at = Duration::ZERO;
                while let Some(knocks) = knocks.get_mut(at.as_secs() as usize) {
                    *knocks += 1;
                    at += served.unwrap_or_default();
                    at += waits.pause(served, BACKOFF_MAX, start + at);
                }
            }
            let busiest = knocks[120..].iter().max().expect("seconds");
            assert!(*busiest < 2_000, "{busiest} in one second, {served:?}");
        }
    }

    /// 20,000 machines whose relay goes away and is back at once.
    #[test]
    fn a_fleet_that_lost_its_relay_comes_back_over_three_seconds() {
        let served = Some(Duration::from_secs(3_600));
        let mut tries = [0_u32; 31];
        for _ in 0..20_000 {
            let pause = Waits::default().pause(served, BACKOFF_MAX, Instant::now());
            tries[pause.as_millis() as usize / 100] += 1;
        }
        let busiest = tries.iter().max().expect("tenths");
        assert!(*busiest < 1_000, "{busiest} in a tenth of a second");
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
