//! Two or more real relays with a Redis and a membership authority, each relay
//! in a network namespace of its own.

use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::Utc;
use serde_json::json;
use tokio::{net::TcpStream, time::sleep};
use tunnel_catalog::{
    CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole,
    PermissionSet, PrincipalIdentity, RedisCatalog, RedisTlsOptions, ServiceSpec, TenantRecord,
    UserRecord,
};
use tunnel_test_harness::{CertificateProfile, FixturePki, OidcFixture};
use uuid::Uuid;

use super::{
    network::{Leg, Network},
    run::{Options, Outcome, of_relay},
};

/// Below the ports Linux gives to outgoing connections.
const FIRST_PORT: u16 = 10_000;
const CALLER: &str = "relay-path-caller";

pub struct Relay {
    pub name: String,
    pub consumer: SocketAddr,
    pub device: SocketAddr,
    config: PathBuf,
    process: Option<Child>,
}

pub struct Group {
    pub relays: Vec<Relay>,
    pub catalog: Arc<RedisCatalog>,
    pub customers: Vec<Customer>,
    directory: PathBuf,
    redis: Child,
    redis_port: u16,
    authority: Child,
    binaries: Vec<PathBuf>,
    network: Network,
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

fn everywhere(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn command(mut command: Command, arguments: &[&str]) -> Outcome {
    let binary = PathBuf::from(command.get_program());
    let output = command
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
    pub async fn prepare(shared: &Shared, options: &Options) -> Outcome<Self> {
        let directory = shared.path("cluster");
        private_directory(&directory)?;
        private_directory(&directory.join("state"))?;
        let first = FIRST_PORT;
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
                .map_err(|error| format!("Redis: {error}"))?;
        recovery
            .activate_deployment_incarnation()
            .await
            .map_err(|error| format!("activating the cluster: {error}"))?;
        let run_id = recovery.bound_redis_run_id();

        let customers = (0..options.customers)
            .map(|n| Customer::new(shared, n))
            .collect::<Outcome<Vec<_>>>()?;
        recovery
            .provision_initial_catalog(&caller_records(shared, &customers))
            .await
            .map_err(|error| format!("the catalog: {error}"))?;

        let mut group = Self {
            relays: Vec::new(),
            catalog: Arc::new(recovery),
            customers,
            redis,
            redis_port,
            // Replaced below, once its files exist.
            authority: Command::new("true")
                .spawn()
                .map_err(|error| error.to_string())?,
            binaries: options.binaries.clone(),
            network: options.network.clone(),
            directory,
        };
        let names = Names {
            namespace,
            incarnation,
            deployment: "relay-path".to_owned(),
            password,
            run_id,
        };
        group.write_relays(shared, options, first, &names)?;
        group.start_authority(shared, first, &names)?;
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
        let relays = 2_u16;
        let network = &options.network;
        let hosts = (0..relays)
            .flat_map(|n| network.both(2 + n))
            .chain(["127.0.0.1".to_owned()])
            .map(|host| format!("\"{host}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let ports = (0..relays).map(|n| (first + 10 + 4 * n).to_string());
        let ports = ports.collect::<Vec<_>>().join(", ");
        let trust = self.directory.join("state/membership-trust.json");
        let directory = shared.directory.display();
        let mut nodes = Vec::new();
        for n in 0..relays {
            let name = format!("relay-{n}");
            let peer = shared
                .pki
                .issue_peer(&name)
                .map_err(|error| error.to_string())?;
            let port = first + 10 + 4 * n;
            let chain = peer.certificate_pem.clone() + &shared.pki.peer_ca.certificate_pem;
            let chain = shared.write(&format!("cluster/{name}.pem"), chain.as_bytes())?;
            let key = shared.write(
                &format!("cluster/{name}.key"),
                peer.private_key_pem.as_bytes(),
            )?;
            let spki = peer
                .spki_fingerprint_sha256()
                .map_err(|error| error.to_string())?;
            let now = Utc::now();
            nodes.push(json!({
                "node_id": name, "peer_endpoint": network.address(Leg::Relay, 2 + n, port).to_string(),
                "server_name": "localhost",
                "keys": [{"key_id": format!("{name}-key"), "spki_sha256": spki,
                    "not_before": now - chrono::Duration::minutes(1),
                    "expires_at": now + chrono::Duration::hours(12), "revoked": false}],
                "checkpoint_client_spkis": [spki],
            }));
            let relay = Relay {
                consumer: network.address(Leg::Caller, 2 + n, port + 1),
                device: network.address(Leg::Exit, 2 + n, port + 2),
                config: self.directory.join(format!("{name}.toml")),
                process: None,
                name,
            };
            let config = format!(
                r#"
consumer_bind = "{consumer}"
device_bind = "{device}"
device_masque = {masque}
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
"#,
                consumer = everywhere(port + 1),
                device = everywhere(port + 2),
                masque = options.transport != "websocket",
                issuer = shared.oidc.issuer,
                redis = self.redis_port,
                namespace = names.namespace,
                incarnation = names.incarnation,
                deployment = names.deployment,
                name = relay.name,
                peer = everywhere(port),
                chain = chain.display(),
                key = key.display(),
                trust = trust.display(),
                authority = first + 1,
                state = self.directory.display(),
                extra = of_relay(&options.relay_settings, usize::from(n)),
                cluster_extra = of_relay(&options.cluster_settings, usize::from(n)),
            );
            write_private(&relay.config, config.as_bytes())?;
            self.relays.push(relay);
        }
        self.write_authority(shared, first, names, (&ports, &hosts), &nodes)
    }

    fn write_authority(
        &self,
        shared: &Shared,
        first: u16,
        names: &Names,
        (ports, hosts): (&str, &str),
        nodes: &[serde_json::Value],
    ) -> Outcome {
        let state = self.directory.join("state");
        let (signing, trust) = (
            state.join("membership-signing.der"),
            state.join("membership-trust.json"),
        );
        let binary = self.binaries[0].join("tunnel-authority");
        command(
            Command::new(&binary),
            &[
                "generate-key",
                "--purpose",
                "membership",
                "--key-id",
                "relay-path",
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
            "revision": 1, "publisher_key_id": "relay-path",
            "publisher_public_key": document["keys"][0]["public_key"], "nodes": nodes,
        });
        let inventory_path = self.directory.join("inventory.json");
        write_private(&inventory_path, inventory.to_string().as_bytes())?;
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
            bind = everywhere(first + 1),
            state = state.display(),
            signing = signing.display(),
            redis_url = redis_url.display(),
        );
        let config_path = self.directory.join("authority.toml");
        write_private(&config_path, config.as_bytes())?;
        command(
            Command::new(&binary),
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

    fn start_authority(&mut self, _shared: &Shared, _first: u16, _names: &Names) -> Outcome {
        let _ = self.authority.wait();
        self.authority = Command::new(self.binaries[0].join("tunnel-authority"))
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

    pub fn start_relay(&mut self, index: usize) -> Outcome {
        let relay = &mut self.relays[index];
        let binaries = &self.binaries[index.min(self.binaries.len() - 1)];
        let node = 2 + u16::try_from(index).map_err(|error| error.to_string())?;
        let binary = || self.network.command(node, &binaries.join("tunnel-relay"));
        let state = self
            .directory
            .join(format!("state/{}-versions.json", relay.name));
        if !state.exists() {
            command(binary(), &["initialize", "--config", text(&relay.config)])?;
            if self.network.is_second(node) {
                // The file is over there.
                fs::write(&state, "").map_err(|error| error.to_string())?;
            }
        }
        let output = self.directory.join(format!("{}.log", relay.name));
        relay.process = Some(
            binary()
                .args(["serve", "--config", text(&relay.config)])
                .stdout(log(&output)?)
                .stderr(log(&output)?)
                .spawn()
                .map_err(|error| error.to_string())?,
        );
        Ok(())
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

    pub fn is_running(&mut self, index: usize) -> bool {
        self.relays[index]
            .process
            .as_mut()
            .is_some_and(|process| matches!(process.try_wait(), Ok(None)))
    }

    pub fn stop(&mut self) {
        let relays = self.relays.iter_mut().filter_map(|it| it.process.as_mut());
        for process in relays.chain([&mut self.authority, &mut self.redis]) {
            let _ = process.kill();
            let _ = process.wait();
        }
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

/// A customer: one caller, and one or more exit nodes with a service each.
pub struct Customer {
    pub tenant: Uuid,
    pub caller: Uuid,
    pub token: String,
    subject: String,
}

impl Customer {
    fn new(shared: &Shared, number: usize) -> Outcome<Self> {
        let tenant = Uuid::new_v4();
        let subject = format!("{CALLER}-{number}");
        let token = shared
            .oidc
            .issue_with(
                &subject,
                tunnel_test_harness::OidcTokenOptions {
                    expires_in: Duration::from_secs(3_600),
                    scope: Some("http:invoke".to_owned()),
                    tenant_id: Some(tenant),
                    ..Default::default()
                },
            )
            .map_err(|error| error.to_string())?;
        Ok(Self {
            tenant,
            caller: Uuid::new_v4(),
            token,
            subject,
        })
    }
}

fn caller_records(shared: &Shared, customers: &[Customer]) -> CatalogFixture {
    let customers = || customers.iter();
    CatalogFixture {
        tenants: customers()
            .map(|customer| TenantRecord {
                tenant_id: customer.tenant,
                display_name: "Relay path".to_owned(),
                active: true,
            })
            .collect(),
        users: customers()
            .map(|customer| UserRecord {
                user_id: customer.caller,
                display_name: "Relay path caller".to_owned(),
            })
            .collect(),
        identities: customers()
            .map(|customer| PrincipalIdentity {
                issuer: shared.oidc.issuer.clone(),
                subject: customer.subject.clone(),
                user_id: customer.caller,
            })
            .collect(),
        memberships: customers()
            .map(|customer| MembershipRecord {
                tenant_id: customer.tenant,
                user_id: customer.caller,
                role: MembershipRole::Member,
                active: true,
            })
            .collect(),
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
bind 0.0.0.0
protected-mode no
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

impl Group {
    /// Write the exit node's configuration and its records.
    pub async fn register_exit(
        &self,
        shared: &Shared,
        options: &Options,
        number: usize,
    ) -> Outcome<(Uuid, Uuid)> {
        let customer = &self.customers[number % self.customers.len()];
        let service = Uuid::new_v4();
        // An exit node keeps its lock beside its configuration.
        private_directory(&shared.path(&format!("exit-{number}")))?;
        let settings = &options.exit_settings;
        let device = Uuid::new_v4();
        let owner = Uuid::new_v4();
        let text = |error: tunnel_test_harness::HarnessError| error.to_string();
        let leaf = shared
            .pki
            .issue(CertificateProfile::device(customer.tenant, device))
            .map_err(text)?;
        let chain = leaf.certificate_pem.clone() + &shared.pki.device_ca.certificate_pem;
        let chain = shared.write(&format!("exit-{number}/exit.pem"), chain.as_bytes())?;
        let key = shared.write(
            &format!("exit-{number}/exit.key"),
            leaf.private_key_pem.as_bytes(),
        )?;
        let relay = &self.relays[1];
        let config = format!(
            r#"
device_id = "{device}"
relay_url = "wss://localhost:{port}/v1/tunnel/control"
[credentials]
client_certificate = "{chain}"
client_key = "{key}"
server_ca = "{directory}/server-ca.pem"
[connection]
transport = "{transport}"
[exports.{service}]
kind = "http-forward"
[exports.{service}.proxy]
upstream = "http://127.0.0.1:{origin}"
[exports.{service}.proxy.options]
request_body_bytes = 1073741824
response_body_bytes = 1073741824
timeout_seconds = 120
{settings}
"#,
            port = relay.device.port(),
            chain = chain.display(),
            key = key.display(),
            directory = shared.directory.display(),
            transport = options.transport,
            origin = super::transfer::ORIGIN_PORT,
        );
        shared.write(&format!("exit-{number}/exit.toml"), config.as_bytes())?;
        let time = |at: time::OffsetDateTime| {
            chrono::DateTime::from_timestamp(at.unix_timestamp(), 0).ok_or("a certificate's time")
        };
        let row = (
            FixtureDevice {
                tenant_id: customer.tenant,
                device_id: device,
                owner_user_id: owner,
                display_name: "Exit".to_owned(),
                active: true,
                last_seen_at: None,
            },
            CredentialRecord {
                tenant_id: customer.tenant,
                device_id: device,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: leaf.spki_fingerprint_sha256().map_err(text)?,
                serial: None,
                not_before: time(leaf.not_before)?,
                expires_at: time(leaf.not_after)?,
                revoked_at: None,
                active: true,
            },
            ServiceSpec {
                tenant_id: customer.tenant,
                device_id: device,
                service_id: service,
                service_type: tunnel_relay::HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                display_name: "Exit proxy".to_owned(),
                capabilities: json!({
                    "operations": [tunnel_relay::HTTP_FORWARD_OPERATION],
                    "http_forward_profile": "http-proxy-v1",
                    "proxy_options": {
                        "request_body_bytes": 1_u64 << 30, "response_body_bytes": 1_u64 << 30,
                        "timeout_seconds": 120,
                    },
                }),
                version: 1,
                active: true,
            },
            GrantSpec {
                tenant_id: customer.tenant,
                principal_id: customer.caller,
                device_id: device,
                service_id: service,
                permissions: PermissionSet {
                    operations: BTreeSet::from([tunnel_relay::HTTP_FORWARD_OPERATION.to_owned()]),
                },
                constraints: json!({}),
                expires_at: None,
                active: true,
            },
        );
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
            tenant_id: customer.tenant,
            user_id: owner,
            role: MembershipRole::Member,
            active: true,
        };
        self.catalog
            .add_fleet_fixture_page(&user, &identity, &membership, &[row])
            .await
            .map_err(|error| format!("registering the exit: {error}"))?;
        Ok((device, service))
    }
}
