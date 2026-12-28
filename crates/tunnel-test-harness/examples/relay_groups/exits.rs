//! Exit nodes: one record, key and certificate each, and one real session each
//! that is opened again whenever it ends, as the CLI's supervisor does.

use std::{
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use futures_util::stream::{self, StreamExt, TryStreamExt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole, PermissionSet,
    PrincipalIdentity, ServiceSpec, UserRecord,
};
use tunnel_exit_node::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, ConnectionTransport,
    CredentialConfig, HttpProxyConfig, LocalExport, LocalExportKind,
};
use tunnel_test_harness::CertificateProfile;
use uuid::Uuid;

use super::{
    group::{Group, Shared, private_directory},
    run::{Options, Outcome, shard::SessionChanges},
    script::Witness,
};

/// As the catalog's bulk loader takes them, and as many as a user may have.
const PAGE: usize = 16;

pub struct Exit {
    pub device: Uuid,
    config: ConnectConfig,
    /// With [`Placement::Direct`], what it chooses from.
    direct: Option<Arc<Targets>>,
    pub ready: AtomicBool,
    /// How often it became ready.
    pub sessions: AtomicU64,
    /// Milliseconds since the start of the run at which it last did.
    pub ready_at: AtomicU64,
    pub errors: AtomicU64,
    /// No proof that an earlier session's upstream writers stopped.
    pub stop_timed_out: AtomicBool,
    /// When it last lost a session, on the same clock, how often it tried
    /// since, and for how many milliseconds the lost relay's claim refused it.
    pub lost_at: AtomicU64,
    pub shard_changes: SessionChanges,
    pub tries: AtomicU64,
    pub refused_for: AtomicU64,
    /// Over all losses: how many, and milliseconds away in all and at most.
    pub losses: AtomicU64,
    pub away: AtomicU64,
    pub longest_away: AtomicU64,
}

/// Which relay a new connection of an exit goes to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Placement {
    /// Any at random, as a load balancer that hashes connections does.  The
    /// two sockets of a session then usually reach two relays.
    Any,
    /// The same relay for every connection of one exit while that relay runs.
    Same,
    /// Any at random for each session, with nothing in between: as `Same`,
    /// for more exits than this computer has ports for a load balancer.
    Direct,
    /// Exits take turns over the relays and stay, whatever becomes of theirs.
    Fixed,
}

/// Which relays run, for the stand-in load balancer.
pub struct Targets {
    devices: Vec<SocketAddr>,
    /// How much of the exits each relay gets beside the others.
    shares: Vec<u32>,
    up: Vec<AtomicBool>,
    pub accepted: Vec<AtomicU64>,
    /// Bytes from the exits and to them over TCP, TLS included, and in how
    /// many reads they came.
    pub carried: [AtomicU64; 2],
    pub reads: [AtomicU64; 2],
    /// Hears of every connection and the relay it goes to.
    pub witness: Witness,
}

impl Targets {
    pub fn new(devices: Vec<SocketAddr>, shares: Vec<u32>, witness: Witness) -> Arc<Self> {
        Arc::new(Self {
            witness,
            shares,
            up: devices.iter().map(|_| AtomicBool::new(true)).collect(),
            accepted: devices.iter().map(|_| AtomicU64::new(0)).collect(),
            carried: Default::default(),
            reads: Default::default(),
            devices,
        })
    }

    /// Copy one direction to its end and count it.
    async fn copy(
        &self,
        way: usize,
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
    ) -> std::io::Result<()> {
        let mut buffer = vec![0; 16 * 1_024];
        loop {
            let length = from.read(&mut buffer).await?;
            if length == 0 {
                return to.shutdown().await;
            }
            self.carried[way].fetch_add(length as u64, Relaxed);
            self.reads[way].fetch_add(1, Relaxed);
            to.write_all(&buffer[..length]).await?;
        }
    }

    pub fn set(&self, relay: usize, up: bool) {
        self.up[relay].store(up, Relaxed);
    }

    pub fn is_up(&self, relay: usize) -> bool {
        self.up[relay].load(Relaxed)
    }

    pub fn any(&self) -> Option<usize> {
        let up = || (0..self.devices.len()).filter(|n| self.is_up(*n));
        let total: u64 = up().map(|n| u64::from(self.shares[n])).sum();
        let chosen = uuid::Uuid::new_v4().as_u64_pair().0 >> 16;
        let mut left = chosen.checked_rem(total)?;
        up().find(|n| {
            let share = u64::from(self.shares[*n]);
            let found = left < share;
            left = left.saturating_sub(share);
            found
        })
    }

    /// Rendezvous hashing: only the exits of a relay that stops move, and
    /// they spread over all the others.
    pub fn of(&self, key: u64) -> Option<usize> {
        let weight = |relay: usize| {
            let mut mixed = key ^ (relay as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            mixed ^ (mixed >> 31)
        };
        (0..self.devices.len())
            .filter(|relay| self.is_up(*relay) && self.shares[*relay] > 0)
            .max_by_key(|relay| weight(*relay))
    }
}

/// Forward TCP connections at a port of its own to a relay that runs.
pub async fn balancer(targets: Arc<Targets>, key: Option<u64>) -> Outcome<u16> {
    balancer_at(targets, key, 0).await
}

/// The same at a port that others were told of before.
pub async fn balancer_at(targets: Arc<Targets>, key: Option<u64>, port: u16) -> Outcome<u16> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                sleep(Duration::from_millis(20)).await;
                continue;
            };
            let relay = key.map_or_else(|| targets.any(), |key| targets.of(key));
            let Some(relay) = relay else { continue };
            targets.accepted[relay].fetch_add(1, Relaxed);
            targets
                .witness
                .say(|| serde_json::json!(["session", key, relay]));
            let targets = targets.clone();
            tokio::spawn(async move {
                let Ok(relay) = TcpStream::connect(targets.devices[relay]).await else {
                    return;
                };
                let _ = client.set_nodelay(true);
                let _ = relay.set_nodelay(true);
                let (from_exit, to_exit) = client.into_split();
                let (from_relay, to_relay) = relay.into_split();
                let _ = tokio::try_join!(
                    targets.copy(0, from_exit, to_relay),
                    targets.copy(1, from_relay, to_exit),
                );
            });
        }
    });
    Ok(port)
}

/// The same for UDP: one relay for each client address.
pub async fn datagram_balancer(targets: Arc<Targets>, key: Option<u64>, port: u16) -> Outcome {
    let front = Arc::new(
        UdpSocket::bind(("127.0.0.1", port))
            .await
            .map_err(|error| error.to_string())?,
    );
    tokio::spawn(async move {
        // Until the relay has said nothing for a minute.
        let mut flows: HashMap<SocketAddr, (usize, Weak<UdpSocket>)> = HashMap::new();
        let mut buffer = vec![0; 65_536];
        loop {
            let Ok((length, client)) = front.recv_from(&mut buffer).await else {
                continue;
            };
            let known = flows
                .get(&client)
                .filter(|(relay, _)| targets.is_up(*relay));
            let mut there = known.and_then(|(_, there)| there.upgrade());
            if there.is_none() {
                let relay = key.map_or_else(|| targets.any(), |key| targets.of(key));
                let Some(relay) = relay else { continue };
                // Each address has ports of its own, and one would not do.
                let from = Ipv4Addr::new(127, 0, port.to_be_bytes()[1], 2);
                let Ok(back) = UdpSocket::bind((from, 0)).await else {
                    continue;
                };
                if back.connect(targets.devices[relay]).await.is_err() {
                    continue;
                }
                targets.accepted[relay].fetch_add(1, Relaxed);
                let back = Arc::new(back);
                let (from, to) = (back.clone(), front.clone());
                tokio::spawn(async move {
                    let mut buffer = vec![0; 4_096];
                    while let Ok(Ok(length)) =
                        timeout(Duration::from_secs(60), from.recv(&mut buffer)).await
                    {
                        let _ = to.send_to(&buffer[..length], client).await;
                    }
                });
                flows.insert(client, (relay, Arc::downgrade(&back)));
                there = Some(back);
            }
            if let Some(there) = there {
                let _ = there.send(&buffer[..length]).await;
            }
        }
    });
    Ok(())
}

/// The stand-in load balancer of one process: a port for each slot.
pub async fn balancers(
    targets: &Arc<Targets>,
    transport: &str,
    placement: Placement,
    slots: usize,
) -> Outcome<Vec<u16>> {
    if placement == Placement::Fixed {
        return Ok(targets.devices.iter().map(SocketAddr::port).collect());
    }
    let mut ports = Vec::new();
    for slot in 0..slots {
        let key = (placement == Placement::Same).then_some(slot as u64);
        let port = balancer(targets.clone(), key).await?;
        if transport == "masque" {
            datagram_balancer(targets.clone(), key, port).await?;
        }
        ports.push(port);
    }
    Ok(ports)
}

fn relay_url(port: u16) -> String {
    format!("wss://localhost:{port}/v1/tunnel/control")
}

/// What an exit's own configuration file would say.  Its certificate and key
/// are in `directory`.
pub fn config(
    device: Uuid,
    service: Uuid,
    directory: &std::path::Path,
    ca: &std::path::Path,
    (transport, websockets): (&str, bool),
    origin: u16,
    port: u16,
) -> Outcome<ConnectConfig> {
    let options = tunnel_http_forward::proxy::Options {
        websockets,
        ..Default::default()
    };
    let mut config = ConnectConfig {
        device_id: device.to_string(),
        relay_url: relay_url(port),
        credentials: CredentialConfig {
            client_certificate: directory.join(format!("{device}.pem")),
            client_key: directory.join(format!("{device}.key")),
            server_ca: ca.to_owned(),
            ..Default::default()
        },
        connection: ConnectionConfig {
            transport: match transport {
                "masque" => ConnectionTransport::Masque,
                "masque-h2" => ConnectionTransport::MasqueH2,
                _ => ConnectionTransport::WebSocket,
            },
            ..Default::default()
        },
        exports: [(
            service.to_string(),
            LocalExport {
                kind: LocalExportKind::HttpForward,
                proxy: Some(HttpProxyConfig {
                    upstream: format!("http://127.0.0.1:{origin}"),
                    host_header: Some(format!("{device}.invalid")),
                    options,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    config
        .credentials
        .pin()
        .map_err(|error| error.to_string())?;
    Ok(config)
}

/// Register `count` exits in a group's catalog.
pub async fn register(
    shared: &Shared,
    group: &Group,
    options: &Options,
    origin: u16,
    ports: &[u16],
    count: usize,
) -> Outcome<Vec<Arc<Exit>>> {
    let directory = shared.path(&format!("g{}/exits", group.index));
    private_directory(&directory)?;
    let ca = shared.path("server-ca.pem");
    let pages = (0..count).step_by(PAGE).map(|first| {
        let (directory, ca) = (directory.clone(), ca.clone());
        async move {
            let rows = (first..count.min(first + PAGE))
                .map(|n| {
                    record(
                        shared,
                        group,
                        options,
                        &directory,
                        &ca,
                        origin,
                        ports[n % ports.len()],
                    )
                })
                .collect::<Outcome<Vec<_>>>()?;
            let owner = Uuid::new_v4();
            let (rows, exits): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
            let rows = rows
                .into_iter()
                .map(|(device, credential, service, grant): Row| {
                    let device = FixtureDevice {
                        owner_user_id: owner,
                        ..device
                    };
                    (device, credential, service, grant)
                })
                .collect::<Vec<_>>();
            let user = UserRecord {
                user_id: owner,
                display_name: "Exit owner".to_owned(),
            };
            let identity = PrincipalIdentity {
                issuer: "urn:agent-uplink:http-fleet".to_owned(),
                subject: owner.to_string(),
                user_id: owner,
            };
            let membership = MembershipRecord {
                tenant_id: group.tenant,
                user_id: owner,
                role: MembershipRole::Member,
                active: true,
            };
            group
                .catalog
                .add_fleet_fixture_page(&user, &identity, &membership, &rows)
                .await
                .map_err(|error| format!("registering exits: {error}"))?;
            Ok::<_, String>(exits)
        }
    });
    let pages: Vec<Vec<_>> = stream::iter(pages).buffered(4).try_collect().await?;
    Ok(pages.into_iter().flatten().collect())
}

type Row = (FixtureDevice, CredentialRecord, ServiceSpec, GrantSpec);

fn record(
    shared: &Shared,
    group: &Group,
    options: &Options,
    directory: &std::path::Path,
    ca: &std::path::Path,
    origin: u16,
    port: u16,
) -> Outcome<(Row, Arc<Exit>)> {
    let device = Uuid::new_v4();
    let leaf = shared
        .pki
        .issue(CertificateProfile::device(group.tenant, device))
        .map_err(|error| error.to_string())?;
    let time = |at: time::OffsetDateTime| {
        chrono::DateTime::from_timestamp(at.unix_timestamp(), 0).ok_or("a certificate's time")
    };
    let write = |name: String, content: &str| {
        super::group::write_private(&directory.join(name), content.as_bytes())
    };
    let chain = leaf.certificate_pem.clone() + &shared.pki.device_ca.certificate_pem;
    write(format!("{device}.pem"), &chain)?;
    write(format!("{device}.key"), &leaf.private_key_pem)?;
    let config = config(
        device,
        group.service,
        directory,
        ca,
        (&options.transport, options.websockets),
        origin,
        port,
    )?;
    let mut capabilities = serde_json::json!({
        "operations": [tunnel_relay::HTTP_FORWARD_OPERATION],
        "http_forward_profile": "http-proxy-v1",
    });
    if options.websockets {
        capabilities["proxy_options"] = serde_json::json!({"websockets": true});
    }
    let row = (
        FixtureDevice {
            tenant_id: group.tenant,
            device_id: device,
            owner_user_id: Uuid::nil(),
            display_name: "Exit".to_owned(),
            active: true,
            last_seen_at: None,
        },
        CredentialRecord {
            tenant_id: group.tenant,
            device_id: device,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: leaf
                .spki_fingerprint_sha256()
                .map_err(|error| error.to_string())?,
            serial: None,
            not_before: time(leaf.not_before)?,
            expires_at: time(leaf.not_after)?,
            revoked_at: None,
            active: true,
        },
        ServiceSpec {
            tenant_id: group.tenant,
            device_id: device,
            service_id: group.service,
            service_type: tunnel_relay::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
            display_name: "Exit proxy".to_owned(),
            capabilities,
            version: 1,
            active: true,
        },
        GrantSpec {
            tenant_id: group.tenant,
            principal_id: group.caller,
            device_id: device,
            service_id: group.service,
            permissions: PermissionSet {
                operations: BTreeSet::from([tunnel_relay::HTTP_FORWARD_OPERATION.to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        },
    );
    Ok((row, Arc::new(Exit::new(device, config, None))))
}

impl Exit {
    pub fn new(device: Uuid, config: ConnectConfig, direct: Option<Arc<Targets>>) -> Self {
        Self {
            direct,
            device,
            config,
            ready: AtomicBool::new(false),
            sessions: AtomicU64::new(0),
            ready_at: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            stop_timed_out: AtomicBool::new(false),
            lost_at: AtomicU64::new(0),
            shard_changes: SessionChanges::default(),
            tries: AtomicU64::new(0),
            refused_for: AtomicU64::new(0),
            losses: AtomicU64::new(0),
            away: AtomicU64::new(0),
            longest_away: AtomicU64::new(0),
        }
    }

    /// What a machine's connector says of itself.
    pub fn is_ready(&self, ready: bool, start: Instant) {
        if self.ready.swap(ready, Relaxed) == ready {
            return;
        }
        let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
        if ready {
            self.sessions.fetch_add(1, Relaxed);
            self.came(now);
        } else {
            self.went(now);
        }
    }

    pub fn failed(&self) {
        self.errors.fetch_add(1, Relaxed);
    }

    /// It has a session again.
    pub fn came(&self, now: u64) {
        self.ready_at.store(now, Relaxed);
        if self.losses.load(Relaxed) > 0 {
            let away = now.saturating_sub(self.lost_at.load(Relaxed));
            self.away.fetch_add(away, Relaxed);
            self.longest_away.fetch_max(away, Relaxed);
        }
    }

    /// It lost its session.
    pub fn went(&self, now: u64) {
        self.lost_at.store(now, Relaxed);
        self.losses.fetch_add(1, Relaxed);
    }

    async fn stop_session(&self, handle: &tunnel_exit_node::ConnectionHandle) {
        // Even a failed session replies only after joining its supervisor.
        // A timeout, however, cannot prove the last sender has stopped.
        if timeout(Duration::from_secs(5), handle.stop())
            .await
            .is_err()
        {
            self.stop_timed_out.store(true, Relaxed);
        }
    }

    /// Hold a session until `stop`, with the delays of `tunnel-exit-node`: up
    /// to a second at first and up to twice as long after each failure, up to
    /// five while another relay's claim stands, and never less than half.
    pub async fn run(self: Arc<Self>, start: Instant, stop: CancellationToken) {
        let mut failures = 0_u32;
        let mut lost = Instant::now();
        while !stop.is_cancelled() {
            let mut config = self.config.clone();
            if let Some(targets) = &self.direct
                && let Some(relay) = targets.any()
            {
                config.relay_url = relay_url(targets.devices[relay].port());
            }
            let options = ConnectOptions::new(config);
            let session = options.cancellation.clone();
            let (mut wait, mut busy, mut let_go) = (None, false, false);
            self.tries.fetch_add(1, Relaxed);
            let opened = Instant::now();
            match timeout(Duration::from_secs(30), tunnel_exit_node::connect(options)).await {
                Ok(Ok(mut handle)) => {
                    if let Ok(Ok(_)) = timeout(Duration::from_secs(30), handle.wait_ready()).await {
                        self.sessions.fetch_add(1, Relaxed);
                        let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
                        self.came(now);
                        self.shard_changes.observe(now);
                        self.ready.store(true, Relaxed);
                        let mut readiness = handle.readiness();
                        tokio::select! {
                            () = stop.cancelled() => {}
                            _ = readiness.wait_for(|state| !state.is_ready()) => {
                                self.shard_changes.observe(start.elapsed().as_millis() as u64);
                            }
                        }
                        self.ready.store(false, Relaxed);
                        if stop.is_cancelled() {
                            self.stop_session(&handle).await;
                            return;
                        }
                        lost = Instant::now();
                        let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
                        self.went(now);
                        self.tries.store(0, Relaxed);
                        self.refused_for.store(0, Relaxed);
                        // Record the loss at Stopping. Closed has the final reason
                        // only after both writers finish, just as in the connector.
                        let lasted = opened.elapsed();
                        self.stop_session(&handle).await;
                        let mut stopped = false;
                        if let tunnel_exit_node::Readiness::Closed { reason } = &*readiness.borrow()
                        {
                            let_go = reason.starts_with(tunnel_exit_node::RELAY_LET_GO_SCOPE);
                            stopped = reason.starts_with(tunnel_exit_node::RELAY_STOPPING_SCOPE);
                        }
                        if let_go || stopped || lasted > Duration::from_secs(60) {
                            failures = 0;
                        }
                    } else {
                        self.errors.fetch_add(1, Relaxed);
                        self.stop_session(&handle).await;
                    }
                }
                Ok(Err(error)) => {
                    if self.errors.fetch_add(1, Relaxed) == 0 {
                        eprintln!("an exit's first failure: {error}");
                    }
                    wait = ClientError::retry_after(&error);
                    busy = matches!(error, ClientError::OwnerBusy);
                    if busy {
                        let refused = u64::try_from(lost.elapsed().as_millis()).unwrap_or(0);
                        self.refused_for.store(refused, Relaxed);
                    }
                }
                Err(_) => {
                    self.errors.fetch_add(1, Relaxed);
                }
            }
            session.cancel();
            let most = if busy { 5 } else { 60 };
            let most = Duration::from_secs((1 << failures.min(6)).min(most));
            failures += 1;
            let part = f64::from(u32::from_be_bytes(
                Uuid::new_v4().as_bytes()[..4]
                    .try_into()
                    .expect("four bytes"),
            )) / f64::from(u32::MAX);
            let delay = most.mul_f64(0.5 + part / 2.0);
            let delay = if let_go {
                Duration::from_millis(200).mul_f64(part)
            } else {
                delay.max(wait.unwrap_or_default())
            };
            tokio::select! {
                () = stop.cancelled() => {}
                () = sleep(delay) => {}
            }
        }
    }
}
