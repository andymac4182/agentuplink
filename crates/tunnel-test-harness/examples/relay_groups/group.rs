//! One group of relays with a Redis and a membership authority of its own.

use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::Utc;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tunnel_catalog::{
    CatalogFixture, MembershipRecord, MembershipRole, PrincipalIdentity, RedisCatalog,
    RedisTlsOptions, TenantRecord, UserRecord,
};
use tunnel_test_harness::{FixturePki, OidcFixture};
use uuid::Uuid;

use super::{
    machines,
    run::{Options, Outcome},
};

/// Below the ports Linux gives to outgoing connections.
const FIRST_PORT: u16 = 10_000;
/// Enough for the 32 relays a cluster may have.
const PORTS_OF_A_GROUP: u16 = 200;
/// After the four ports of each relay.
const PUBLIC_PORTS: u16 = 140;
const CALLER: &str = "relay-groups-caller";
pub(super) const CALLER_TTL: Duration = Duration::from_secs(3_600);

pub struct Relay {
    pub name: String,
    pub consumer: SocketAddr,
    pub device: SocketAddr,
    metrics: SocketAddr,
    /// Where it serves machines with T3 Code and their callers.
    pub public: SocketAddr,
    config: PathBuf,
    /// Where its program is.
    pub binaries: PathBuf,
    process: Option<Child>,
}

pub struct Group {
    pub index: usize,
    pub relays: Vec<Relay>,
    pub catalog: Arc<RedisCatalog>,
    pub tenant: Uuid,
    pub caller: Uuid,
    pub service: Uuid,
    pub token: String,
    /// A valid tenant member who deliberately has no service grants.
    pub ungranted_token: String,
    /// The one port of all public names, for the stand-in load balancer.
    pub public_port: u16,
    namespace: String,
    directory: PathBuf,
    redis: Child,
    redis_port: u16,
    authority: Child,
    binaries: PathBuf,
    shard_samples: bool,
}

/// The certificates every group shares, and where the files are.
pub struct Shared {
    pub pki: FixturePki,
    /// Redis's OpenSSL may know no ML-DSA.
    pub classical: FixturePki,
    pub oidc: OidcFixture,
    pub directory: PathBuf,
}

impl Shared {
    pub fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    pub fn write(&self, name: &str, content: &[u8]) -> Outcome<PathBuf> {
        let path = self.path(name);
        write_private(&path, content)?;
        Ok(path)
    }
}

pub fn private_directory(path: &Path) -> Outcome {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path).map_err(|error| error.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| error.to_string())
}

pub fn write_private(path: &Path, content: &[u8]) -> Outcome {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content).map_err(|error| error.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| error.to_string())
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// Where a relay binds for its peers (66), and where they find it (77).
fn peer_address(options: &Options, network: u8, relay: u16, port: u16) -> SocketAddr {
    if options.linked {
        let host = u8::try_from(relay + 1).expect("few relays");
        SocketAddr::from(([10, network, 0, host], port))
    } else {
        local(port)
    }
}

/// The hosts that the endpoint policies allow.
fn peer_hosts(options: &Options) -> String {
    // One more, for a relay that moves.
    let relays = u16::try_from(options.relays).expect("few relays") + 1;
    let hosts = (0..relays).map(|n| peer_address(options, 77, n, 1).ip());
    let hosts = hosts.map(|host| format!("\"{host}\""));
    let hosts: std::collections::BTreeSet<_> = hosts.collect();
    hosts.into_iter().collect::<Vec<_>>().join(", ")
}

fn command(binary: &Path, arguments: &[&str]) -> Outcome {
    let output = Command::new(binary)
        .args(arguments)
        .output()
        .map_err(|error| format!("{}: {error}", binary.display()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{} {}: {}",
        binary.display(),
        arguments[0],
        String::from_utf8_lossy(&output.stderr)
    ))
}

fn log(path: &Path) -> Outcome<Stdio> {
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| error.to_string())?;
    Ok(Stdio::from(file))
}

fn text(path: &Path) -> &str {
    path.to_str().expect("the directory's name is UTF-8")
}

impl Group {
    /// Start Redis and the authority, and write the relays' files.
    pub async fn prepare(shared: &Shared, options: &Options, index: usize) -> Outcome<Self> {
        let directory = shared.path(&format!("g{index}"));
        private_directory(&directory)?;
        private_directory(&directory.join("state"))?;
        let first = FIRST_PORT
            + PORTS_OF_A_GROUP * u16::try_from(index).map_err(|error| error.to_string())?;
        let public_port = first + PORTS_OF_A_GROUP - 1;
        let suffix = Uuid::new_v4().simple().to_string();
        let namespace = format!("test-http-fleet-{suffix}");
        let incarnation = format!("fleet-{suffix}");
        let password = Uuid::new_v4().simple().to_string();

        let redis_port = first;
        let redis = start_redis(shared, &directory, redis_port, &namespace, &password)?;
        let url = format!("rediss://localhost:{redis_port}/0");
        let tls = || {
            RedisTlsOptions::with_root_cert_pem(
                shared
                    .classical
                    .server_ca
                    .certificate_pem
                    .clone()
                    .into_bytes(),
            )
        };
        wait_for_port(local(redis_port)).await?;
        let recovery =
            RedisCatalog::connect_for_recovery_with_tls(&url, &namespace, &incarnation, tls())
                .await
                .map_err(|error| format!("Redis of group {index}: {error}"))?;
        recovery
            .activate_deployment_incarnation()
            .await
            .map_err(|error| format!("activating group {index}: {error}"))?;
        let run_id = recovery.bound_redis_run_id();

        let (tenant, caller, ungranted, service) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        recovery
            .provision_initial_catalog(&caller_records(shared, tenant, caller, ungranted))
            .await
            .map_err(|error| format!("the catalog of group {index}: {error}"))?;
        let token = shared
            .oidc
            .issue_with(
                CALLER,
                tunnel_test_harness::OidcTokenOptions {
                    expires_in: CALLER_TTL,
                    scope: Some("http:invoke".to_owned()),
                    tenant_id: Some(tenant),
                    ..Default::default()
                },
            )
            .map_err(|error| error.to_string())?;
        let ungranted_token = shared
            .oidc
            .issue_with(
                "relay-groups-ungranted",
                tunnel_test_harness::OidcTokenOptions {
                    expires_in: CALLER_TTL,
                    scope: Some("http:invoke".to_owned()),
                    tenant_id: Some(tenant),
                    ..Default::default()
                },
            )
            .map_err(|error| error.to_string())?;

        let mut group = Self {
            index,
            relays: Vec::new(),
            catalog: Arc::new(recovery),
            tenant,
            caller,
            service,
            token,
            ungranted_token,
            redis,
            redis_port,
            // Replaced below, once its files exist.
            authority: Command::new("true")
                .spawn()
                .map_err(|error| error.to_string())?,
            binaries: options.first_binaries.clone(),
            shard_samples: options.shard_samples(),
            directory,
            public_port,
            namespace: namespace.clone(),
        };
        let names = Names {
            namespace,
            incarnation,
            deployment: format!("fleet-{index}"),
            password,
            run_id,
        };
        group.write_relays(shared, options, first, &names)?;
        if options.machines > 0 {
            machines::prepare(&group)?;
        }
        group.start_authority()?;
        wait_for_port(local(first + 1)).await?;
        Ok(group)
    }

    fn write_relays(
        &mut self,
        shared: &Shared,
        options: &Options,
        first: u16,
        names: &Names,
    ) -> Outcome {
        let relays = u16::try_from(options.relays).map_err(|error| error.to_string())?;
        let ports = (0..relays).map(|n| (first + 10 + 4 * n).to_string());
        let ports = ports.collect::<Vec<_>>().join(", ");
        let trust = self.directory.join("state/membership-trust.json");
        let directory = shared.directory.display();
        let mut nodes = Vec::new();
        for n in 0..relays {
            let name = format!("g{}r{n}", self.index);
            let peer = shared
                .pki
                .issue_peer(&name)
                .map_err(|error| error.to_string())?;
            let port = first + 10 + 4 * n;
            let chain = peer.certificate_pem.clone() + &shared.pki.peer_ca.certificate_pem;
            let chain = shared.write(&format!("g{}/{name}.pem", self.index), chain.as_bytes())?;
            let key = shared.write(
                &format!("g{}/{name}.key", self.index),
                peer.private_key_pem.as_bytes(),
            )?;
            let spki = peer
                .spki_fingerprint_sha256()
                .map_err(|error| error.to_string())?;
            let now = Utc::now();
            nodes.push(json!({
                "node_id": name, "peer_endpoint": peer_address(options, 77, n, port).to_string(),
                "server_name": "localhost",
                "keys": [{"key_id": format!("{name}-key"), "spki_sha256": spki,
                    "not_before": now - chrono::Duration::minutes(1),
                    "expires_at": now + chrono::Duration::hours(12), "revoked": false}],
                "checkpoint_client_spkis": [spki],
            }));
            let relay = Relay {
                consumer: local(port + 1),
                device: local(port + 2),
                metrics: local(port + 3),
                public: local(first + PUBLIC_PORTS + n),
                binaries: options.first_binaries.clone(),
                config: self.directory.join(format!("{name}.toml")),
                process: None,
                name,
            };
            let config = format!(
                r#"
consumer_bind = "{consumer}"
device_bind = "{device}"
device_masque = {masque}
metrics_bind = "{metrics}"
oidc_issuer = "{issuer}"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "{directory}/jwks.json"
redis_url = "rediss://localhost:{redis}/0"
redis_namespace = "{namespace}"
redis_tls_root_ca_path = "{directory}/redis-ca.pem"
device_tls_cert_chain = "{directory}/server.pem"
device_tls_private_key = "{directory}/server.key"
device_tls_client_ca = "{directory}/device-ca.pem"
consumer_tls_cert_chain = "{directory}/server.pem"
consumer_tls_private_key = "{directory}/server.key"
node_id = "{name}"
deployment_incarnation = "{incarnation}"
max_devices = 25000
listener_max_connections = 4096
{extra}
[http_forward]
profiles = ["http-proxy-v1"]
[cluster]
deployment_id = "{deployment}"
peer_bind = "{peer}"
peer_tls_cert_chain = "{chain}"
peer_tls_private_key = "{key}"
peer_tls_client_ca = "{directory}/peer-ca.pem"
membership_signer_trust_path = "{trust}"
checkpoint_authority_endpoint = "https://localhost:{authority}/v1/checkpoint"
checkpoint_authority_trust_path = "{directory}/server-ca.pem"
checkpoint_authority_client_cert_chain = "{chain}"
checkpoint_authority_client_private_key = "{key}"
membership_version_state_path = "{state}/state/{name}-versions.json"
{cluster_extra}
[cluster.endpoint_policy]
allowed_hosts = [{hosts}]
allowed_server_names = ["localhost"]
allowed_ports = [{ports}]
{public}"#,
                public = if options.machines > 0 {
                    let state = self.public_state(usize::from(n));
                    machines::table(shared, relay.public, self.public_port, &state)
                } else {
                    String::new()
                },
                consumer = relay.consumer,
                device = relay.device,
                metrics = relay.metrics,
                masque = options.transport != "websocket",
                issuer = shared.oidc.issuer,
                redis = match options.redis_ports[usize::from(n)] {
                    0 => self.redis_port,
                    port => port,
                },
                namespace = names.namespace,
                incarnation = names.incarnation,
                deployment = names.deployment,
                name = relay.name,
                peer = peer_address(options, 66, n, port),
                chain = chain.display(),
                key = key.display(),
                trust = trust.display(),
                authority = first + 1,
                state = self.directory.display(),
                hosts = peer_hosts(options),
                extra = options.relay_settings,
                cluster_extra = options.cluster_settings,
            );
            write_private(&relay.config, config.as_bytes())?;
            self.relays.push(relay);
        }
        self.write_authority(shared, options, first, names, &ports, &nodes)
    }

    fn write_authority(
        &self,
        shared: &Shared,
        options: &Options,
        first: u16,
        names: &Names,
        ports: &str,
        nodes: &[serde_json::Value],
    ) -> Outcome {
        let state = self.directory.join("state");
        let (signing, trust) = (
            state.join("membership-signing.der"),
            state.join("membership-trust.json"),
        );
        let binary = self.binaries.join("tunnel-authority");
        command(
            &binary,
            &[
                "generate-key",
                "--purpose",
                "membership",
                "--key-id",
                "relay-groups",
                "--private-key",
                text(&signing),
                "--public-keys",
                text(&trust),
            ],
        )?;
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&trust).map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
        let inventory = json!({
            "schema_version": 1, "deployment_id": names.deployment,
            "redis_namespace": names.namespace, "deployment_incarnation": names.incarnation,
            "revision": 1, "publisher_key_id": "relay-groups",
            "publisher_public_key": document["keys"][0]["public_key"], "nodes": nodes,
        });
        let inventory_path = self.directory.join("inventory.json");
        write_private(&inventory_path, inventory.to_string().as_bytes())?;
        write_private(
            &self.directory.join("redis-run-id.txt"),
            names.run_id.as_bytes(),
        )?;
        let redis_url = self.directory.join("redis-url.txt");
        let login = format!("publisher:{}", names.password);
        let url = format!("rediss://{login}@localhost:{}/0", self.redis_port);
        write_private(&redis_url, url.as_bytes())?;
        let directory = shared.directory.display();
        let config = format!(
            r#"
schema_version = 1
bind = "{bind}"
state_path = "{state}/membership-state.json"
signing_key_path = "{signing}"
redis_url_path = "{redis_url}"
redis_ca_path = "{directory}/redis-ca.pem"
tls_cert_chain = "{directory}/server.pem"
tls_private_key = "{directory}/server.key"
tls_client_ca = "{directory}/peer-ca.pem"
[endpoint_policy]
allowed_hosts = [{hosts}]
allowed_server_names = ["localhost"]
allowed_ports = [{ports}]
"#,
            hosts = peer_hosts(options),
            bind = local(first + 1),
            state = state.display(),
            signing = signing.display(),
            redis_url = redis_url.display(),
        );
        let config_path = self.directory.join("authority.toml");
        write_private(&config_path, config.as_bytes())?;
        command(
            &binary,
            &[
                "initialize-membership",
                "--config",
                text(&config_path),
                "--inventory",
                text(&inventory_path),
                "--expected-redis-run-id",
                &names.run_id,
            ],
        )
    }

    /// End a relay for good and start another one in its place, at `host` of
    /// the peers' networks if given, with a key of its own that the authority
    /// approves in place of the old one.
    pub async fn replace_relay(
        &mut self,
        shared: &Shared,
        index: usize,
        host: Option<u8>,
    ) -> Outcome {
        let said = |error: std::io::Error| error.to_string();
        if self.is_running(index) {
            self.signal_relay(index, "KILL")?;
        }
        self.wait_relay(index);
        let name = self.relays[index].name.clone();
        let peer = shared
            .pki
            .issue_peer(&name)
            .map_err(|error| error.to_string())?;
        let chain = peer.certificate_pem.clone() + &shared.pki.peer_ca.certificate_pem;
        write_private(
            &self.directory.join(format!("{name}.pem")),
            chain.as_bytes(),
        )?;
        write_private(
            &self.directory.join(format!("{name}.key")),
            peer.private_key_pem.as_bytes(),
        )?;
        let spki = peer
            .spki_fingerprint_sha256()
            .map_err(|error| error.to_string())?;

        let inventory_path = self.directory.join("inventory.json");
        let read = fs::read(&inventory_path).map_err(said)?;
        let mut inventory: serde_json::Value =
            serde_json::from_slice(&read).map_err(|error| error.to_string())?;
        let revision = inventory["revision"].as_u64().ok_or("a revision")?;
        inventory["revision"] = json!(revision + 1);
        let node = &mut inventory["nodes"][index];
        node["keys"][0]["key_id"] = json!(format!("{name}-key-{}", revision + 1));
        node["keys"][0]["spki_sha256"] = json!(spki);
        node["checkpoint_client_spkis"] = json!([spki]);
        if let Some(host) = host {
            let old = node["peer_endpoint"].as_str().ok_or("an endpoint")?;
            let port = old.rsplit(':').next().ok_or("a port")?.to_owned();
            node["peer_endpoint"] = json!(format!("10.77.0.{host}:{port}"));
            let config = fs::read_to_string(&self.relays[index].config).map_err(said)?;
            let bound = format!("10.66.0.{}:{port}", index + 1);
            let config = config.replace(&bound, &format!("10.66.0.{host}:{port}"));
            write_private(&self.relays[index].config, config.as_bytes())?;
        }
        write_private(&inventory_path, inventory.to_string().as_bytes())?;
        let run_id = fs::read_to_string(self.directory.join("redis-run-id.txt")).map_err(said)?;
        let _ = self.authority.kill();
        let _ = self.authority.wait();
        command(
            &self.binaries.join("tunnel-authority"),
            &[
                "approve-membership",
                "--config",
                text(&self.directory.join("authority.toml")),
                "--inventory",
                text(&inventory_path),
                "--expected-revision",
                &revision.to_string(),
                "--expected-redis-run-id",
                &run_id,
            ],
        )?;
        self.start_authority()?;
        // It is refused until the authority has published once.
        for _ in 0..40 {
            self.start_relay(index)?;
            sleep(Duration::from_secs(2)).await;
            if self.is_running(index) {
                return Ok(());
            }
            self.wait_relay(index);
        }
        Err(format!("{name} did not start again"))
    }

    fn start_authority(&mut self) -> Outcome {
        let _ = self.authority.wait();
        self.authority = Command::new(self.binaries.join("tunnel-authority"))
            .args([
                "serve",
                "--config",
                text(&self.directory.join("authority.toml")),
            ])
            .stdout(Stdio::null())
            .stderr(log(&self.directory.join("authority.log"))?)
            .spawn()
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn config(&self, relay: usize) -> &Path {
        &self.relays[relay].config
    }

    pub fn public_state(&self, relay: usize) -> PathBuf {
        self.directory.join(format!("public-{relay}"))
    }

    pub fn redis_url(&self) -> String {
        format!("rediss://localhost:{}/0", self.redis_port)
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// One of the relay's other commands, to its end.
    pub fn run_relay(&self, index: usize, arguments: &[&str]) -> Outcome {
        let relay = &self.relays[index];
        let config = ["--config", text(&relay.config)];
        command(
            &relay.binaries.join("tunnel-relay"),
            &[arguments, &config].concat(),
        )
    }

    pub fn start_relay(&mut self, index: usize) -> Outcome {
        let relay = &mut self.relays[index];
        let binary = relay.binaries.join("tunnel-relay");
        let state = self
            .directory
            .join(format!("state/{}-versions.json", relay.name));
        if !state.exists() {
            command(&binary, &["initialize", "--config", text(&relay.config)])?;
        }
        let output = self.directory.join(format!("{}.log", relay.name));
        let mut command = Command::new(&binary);
        if self.shard_samples {
            command.env("TUNNEL_RELAY_SHARD_SAMPLES", "1");
        } else {
            command.env_remove("TUNNEL_RELAY_SHARD_SAMPLES");
        }
        relay.process = Some(
            command
                .args(["serve", "--config", text(&relay.config)])
                .env(
                    "RUST_LOG",
                    std::env::var("RELAY_LOG").unwrap_or_else(|_| "warn".to_owned()),
                )
                .stdout(log(&output)?)
                .stderr(log(&output)?)
                .spawn()
                .map_err(|error| error.to_string())?,
        );
        Ok(())
    }

    /// `SIGTERM`, or `SIGKILL` when `hard`.  Does not wait.
    /// `signal` is a name as `kill` takes it.
    pub fn signal_relay(&mut self, index: usize, signal: &str) -> Outcome {
        let process = self.relays[index].process.as_ref().ok_or("not running")?;
        let id = process.id().to_string();
        command(Path::new("/bin/kill"), &["-s", signal, &id])
    }

    /// Change one relay's Redis transport mode and require its SIGHUP
    /// confirmation before the fixture continues.
    pub async fn set_redis_transport(&mut self, index: usize, mode: Option<&str>) -> Outcome {
        if !matches!(mode, None | Some("off" | "maintenance" | "authorization")) {
            return Err("unsupported Redis transport mode".to_owned());
        }
        let relay = self.relays.get(index).ok_or("no such relay")?;
        let (config_path, relay_name) = (relay.config.clone(), relay.name.clone());
        let config = fs::read_to_string(&config_path).map_err(|error| error.to_string())?;
        let mut lines = config
            .lines()
            .filter(|line| !line.trim_start().starts_with("redis_transport ="))
            .collect::<Vec<_>>();
        if let Some(mode) = mode.filter(|mode| *mode != "off") {
            let setting = match mode {
                "maintenance" => "redis_transport = \"maintenance\"",
                "authorization" => "redis_transport = \"authorization\"",
                _ => unreachable!("off was filtered above"),
            };
            lines.insert(0, setting);
        }
        let updated = format!("{}\n", lines.join("\n"));
        write_private(&config_path, updated.as_bytes())?;

        let log_path = self.directory.join(format!("{relay_name}.log"));
        let offset = fs::metadata(&log_path)
            .map_err(|error| error.to_string())?
            .len();
        self.signal_relay(index, "HUP")?;
        let expected = mode.unwrap_or("off");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let log = fs::read(&log_path).map_err(|error| error.to_string())?;
            let start = usize::try_from(offset).map_err(|error| error.to_string())?;
            let appended = String::from_utf8_lossy(log.get(start..).unwrap_or_default());
            let expected_line = format!("tunnel-relay: Redis transport in use: {expected}");
            if appended.lines().any(|line| line == expected_line.as_str()) {
                return Ok(());
            }
            if appended.contains("lane changes so far back to redis-rs")
                || appended.contains("is not in use on every lane")
                || appended.contains("Redis transport unchanged")
            {
                return Err(format!(
                    "relay {index} failed Redis transport switch to {expected}"
                ));
            }
            if !self.is_running(index) {
                return Err(format!(
                    "relay {index} exited during Redis transport switch to {expected}"
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "relay {index} did not confirm Redis transport {expected}"
                ));
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn set_redis_transport_on(
        &mut self,
        relays: &[usize],
        mode: Option<&str>,
    ) -> Outcome {
        for &index in relays {
            self.set_redis_transport(index, mode).await?;
        }
        Ok(())
    }

    pub fn assert_redis_transport_logs_clean(&self, managed_relays: &[usize]) -> Outcome {
        if managed_relays
            .iter()
            .any(|&index| index >= self.relays.len())
        {
            return Err("managed Redis transport check names a missing relay".to_owned());
        }
        for (index, relay) in self.relays.iter().enumerate() {
            let log_path = self.directory.join(format!("{}.log", relay.name));
            let log = fs::read_to_string(log_path).map_err(|error| error.to_string())?;
            if log.contains("lane changes so far back to redis-rs")
                || log.contains("is not in use on every lane")
                || log.contains("Redis transport unchanged")
            {
                return Err(format!(
                    "relay {} logged a Redis transport fallback or failed switch",
                    relay.name
                ));
            }
            let config = fs::read_to_string(&relay.config).map_err(|error| error.to_string())?;
            if config
                .lines()
                .any(|line| line.trim_start().starts_with("redis_transport ="))
            {
                return Err(format!(
                    "relay {} did not finish at default Redis transport off",
                    relay.name
                ));
            }
            if managed_relays.contains(&index) {
                for mode in ["maintenance", "authorization", "off"] {
                    let expected = format!("tunnel-relay: Redis transport in use: {mode}");
                    if !log.lines().any(|line| line == expected.as_str()) {
                        return Err(format!(
                            "relay {} did not confirm Redis transport {mode}",
                            relay.name
                        ));
                    }
                }
            } else if ["maintenance", "authorization"].iter().any(|mode| {
                let expected = format!("tunnel-relay: Redis transport in use: {mode}");
                log.lines().any(|line| line == expected.as_str())
            }) {
                return Err(format!(
                    "prior relay {} changed from its default Redis transport",
                    relay.name
                ));
            }
        }
        Ok(())
    }

    pub fn relay_exit(&mut self, index: usize) -> Outcome<std::process::ExitStatus> {
        self.relays[index]
            .process
            .take()
            .ok_or_else(|| format!("relay {index} has no child process"))?
            .wait()
            .map_err(|error| format!("waiting for relay {index}: {error}"))
    }

    pub fn wait_relay(&mut self, index: usize) {
        let _ = self.relay_exit(index);
    }

    pub fn is_running(&mut self, index: usize) -> bool {
        self.relays[index]
            .process
            .as_mut()
            .is_some_and(|process| matches!(process.try_wait(), Ok(None)))
    }

    /// The end of a relay's log.
    pub fn log_of(&self, index: usize) -> String {
        let path = self
            .directory
            .join(format!("{}.log", self.relays[index].name));
        let log = fs::read_to_string(path).unwrap_or_default();
        let lines: Vec<_> = log.lines().collect();
        lines[lines.len().saturating_sub(6)..].join("\n")
    }

    pub fn kill_redis(&mut self) {
        let _ = self.redis.kill();
        let _ = self.redis.wait();
    }

    /// Resident MiB of Redis, the authority and the relays together.
    pub fn memory(&self) -> [u64; 3] {
        let relays = self
            .relays
            .iter()
            .filter_map(|relay| relay.process.as_ref());
        [
            resident(self.redis.id()),
            resident(self.authority.id()),
            relays.map(|relay| resident(relay.id())).sum(),
        ]
    }

    /// CPU seconds so far of Redis, the authority and the relays together.
    pub fn cpu(&self) -> [f64; 3] {
        let relays = self
            .relays
            .iter()
            .filter_map(|relay| relay.process.as_ref());
        [
            cpu_seconds(self.redis.id()),
            cpu_seconds(self.authority.id()),
            relays.map(|relay| cpu_seconds(relay.id())).sum(),
        ]
    }

    pub fn stop(&mut self) {
        for index in 0..self.relays.len() {
            let _ = self.signal_relay(index, "KILL");
            self.wait_relay(index);
        }
        let _ = self.authority.kill();
        let _ = self.authority.wait();
        self.kill_redis();
    }

    pub fn assert_stopped(&mut self) -> Outcome {
        if self.relays.iter().any(|relay| relay.process.is_some()) {
            return Err("a relay child was not reaped".to_owned());
        }
        if self
            .authority
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_none()
        {
            return Err("the membership authority child is still running".to_owned());
        }
        if self
            .redis
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_none()
        {
            return Err("the disposable Redis child is still running".to_owned());
        }
        Ok(())
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Names {
    namespace: String,
    incarnation: String,
    deployment: String,
    password: String,
    run_id: String,
}

fn caller_records(shared: &Shared, tenant: Uuid, caller: Uuid, ungranted: Uuid) -> CatalogFixture {
    CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id: tenant,
            display_name: "Relay fleet".to_owned(),
            active: true,
        }],
        users: vec![
            UserRecord {
                user_id: caller,
                display_name: "Relay fleet caller".to_owned(),
            },
            UserRecord {
                user_id: ungranted,
                display_name: "Relay fleet ungranted caller".to_owned(),
            },
        ],
        identities: vec![
            PrincipalIdentity {
                issuer: shared.oidc.issuer.clone(),
                subject: CALLER.to_owned(),
                user_id: caller,
            },
            PrincipalIdentity {
                issuer: shared.oidc.issuer.clone(),
                subject: "relay-groups-ungranted".to_owned(),
                user_id: ungranted,
            },
        ],
        memberships: vec![
            MembershipRecord {
                tenant_id: tenant,
                user_id: caller,
                role: MembershipRole::Member,
                active: true,
            },
            MembershipRecord {
                tenant_id: tenant,
                user_id: ungranted,
                role: MembershipRole::Member,
                active: true,
            },
        ],
        ..CatalogFixture::default()
    }
}

fn start_redis(
    shared: &Shared,
    directory: &Path,
    port: u16,
    namespace: &str,
    password: &str,
) -> Outcome<Child> {
    let config = format!(
        r"
port 0
tls-port {port}
bind 127.0.0.1
dir {directory}
tls-cert-file {shared}/redis.pem
tls-key-file {shared}/redis.key
tls-ca-cert-file {shared}/redis-ca.pem
tls-auth-clients no
appendonly yes
appendfsync always
no-appendfsync-on-rewrite no
maxmemory-policy noeviction
save {quote}{quote}
user publisher on >{password} ~tunnel-catalog:{namespace}:membership:operator:* +ping +info +eval +hget +hlen +hset +expire
",
        directory = directory.display(),
        shared = shared.directory.display(),
        quote = '"',
    );
    let path = directory.join("redis.conf");
    write_private(&path, config.as_bytes())?;
    Command::new("redis-server")
        .arg(&path)
        .stdout(log(&directory.join("redis.log"))?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("redis-server: {error}"))
}

pub async fn wait_for_port(address: SocketAddr) -> Outcome {
    let until = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(address).await.is_err() {
        if Instant::now() > until {
            return Err(format!("nothing listens at {address}"));
        }
        sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// The shard sampler also checks HTTP framing and exact integer gauges.
pub(super) async fn metrics_response(relay: &Relay) -> Option<String> {
    let read = async {
        let mut stream = TcpStream::connect(relay.metrics).await.ok()?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nhost: metrics\r\nconnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.ok()?;
        Some(answer)
    };
    timeout(Duration::from_secs(3), read).await.ok().flatten()
}

/// A relay's metrics, by series with its labels.
pub async fn metrics(relay: &Relay) -> Option<Vec<(String, f64)>> {
    let answer = metrics_response(relay).await?;
    let series = answer.lines().filter(|line| !line.starts_with('#'));
    let series = series.filter_map(|line| {
        let (name, value) = line.rsplit_once(' ')?;
        Some((name.to_owned(), value.trim().parse().ok()?))
    });
    Some(series.collect())
}

pub fn value(metrics: &[(String, f64)], name: &str) -> f64 {
    let named = metrics.iter().filter(|(series, _)| {
        series
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('{'))
    });
    named.map(|(_, value)| value).sum()
}

fn resident(process: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{process}/status")).unwrap_or_default();
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let number = line.and_then(|line| line.split_whitespace().next()?.parse::<u64>().ok());
    number.unwrap_or(0) / 1024
}

fn cpu_seconds(process: u32) -> f64 {
    let stat = fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    let fields: Vec<_> = stat.rsplit(") ").next().unwrap_or("").split(' ').collect();
    let ticks = |index: usize| fields.get(index).and_then(|it| it.parse::<f64>().ok());
    (ticks(11).unwrap_or(0.0) + ticks(12).unwrap_or(0.0)) / 100.0
}
