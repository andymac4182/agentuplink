//! Writes a fleet's credentials and configuration, and fills its catalog.
//!
//! Run `--step files` before Redis starts, then `--step catalog`. A device-only
//! fixture without a public listener uses `--step private-catalog` instead.

use std::io::{BufWriter, Write};
use std::net::{TcpListener, UdpSocket};
use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, TryStreamExt, stream};
use serde_json::json;
use tunnel_catalog::{
    AddressAccess, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord,
    MembershipRole, PermissionSet, PrincipalIdentity, PublicAddress, RedisCatalog, RedisTlsOptions,
    ServiceSpec, TenantRecord, UserRecord,
};
use tunnel_connector::ConnectorToken;
use tunnel_public::{Operator, State, Store, StoreTls, identity::Person};
use tunnel_relay::{HTTP_FORWARD_OPERATION, HTTP_FORWARD_SERVICE_TYPE, ServeFile, public};
use tunnel_test_harness::{
    CertificateProfile, FixturePki, OidcFixture, OidcTokenOptions, Validity,
};
use uuid::Uuid;

use crate::{
    Arguments, DOMAIN, Exit, Failure, Fleet, Kind, TENANT,
    call::{Target, targets_file},
    exits_file,
};

const ISSUER: &str = "https://issuer.fleet.test/";
const AUDIENCE: &str = "agent-tunnel";
const CALLER: &str = "fleet-caller";
/// Who vouches for the people with T3 machines.  Nobody signs in.
const PEOPLE: &str = "https://people.fleet.test";
/// Also what the catalog's fleet page takes.
const DEVICES_PER_OWNER: usize = 16;
const MACHINES_PER_PERSON: usize = 40;

/// What the second step needs of the first.
#[derive(serde::Deserialize, serde::Serialize)]
struct Plan {
    redis_port: u16,
    namespace: String,
    incarnation: String,
}

impl Plan {
    fn redis_url(&self) -> String {
        format!("rediss://localhost:{}/0", self.redis_port)
    }
}

enum Scope {
    Full,
    Devices,
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    match arguments.get("step", String::new())?.as_str() {
        "files" => files(arguments),
        "catalog" => catalog(arguments, Scope::Full).await,
        // A distinct step also makes older fleet binaries reject this request
        // before doing any work, even if they ignore unknown argument names.
        "private-catalog" => catalog(arguments, Scope::Devices).await,
        _ => Err("--step files, --step catalog or --step private-catalog".into()),
    }
}

fn serve_file(directory: &Path) -> Result<ServeFile, Failure> {
    ServeFile::parse(&std::fs::read_to_string(directory.join("relay.toml"))?)
        .map_err(|error| error.to_string().into())
}

// Reject an inconsistent trial before connecting to Redis or provisioning users.
fn check_private(arguments: &Arguments, plan: &Plan) -> Result<(), Failure> {
    if arguments.get(Kind::T3.name(), 0usize)? != 0 {
        return Err("private-catalog cannot prepare T3 exits".into());
    }
    for kind in [Kind::WebSocket, Kind::MasqueH2, Kind::Masque] {
        arguments.get(kind.name(), 0usize)?;
    }
    let config = serve_file(&arguments.directory)?.config;
    if config.public.is_some() {
        return Err("private-catalog requires a config without [public]".into());
    }
    if config.redis_url != plan.redis_url()
        || config.redis_namespace != plan.namespace
        || config.deployment_incarnation != plan.incarnation
    {
        return Err("private-catalog Redis settings disagree with plan.json".into());
    }
    Ok(())
}

/// A CA with a server certificate for these names, as PEM: CA, chain, key.
fn server(names: &[&str]) -> Result<[String; 3], Failure> {
    let (ca_key, key) = (rcgen::KeyPair::generate()?, rcgen::KeyPair::generate()?);
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "fleet CA");
    let ca = ca.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key)?;
    let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
    let leaf = rcgen::CertificateParams::new(names)?.signed_by(&key, &issuer)?;
    Ok([ca.pem(), leaf.pem(), key.serialize_pem()])
}

// The device listener also serves MASQUE over UDP. Keep a TCP candidate
// with a busy UDP port out of the kernel's pool until a retry succeeds.
fn device_sockets() -> std::io::Result<(TcpListener, UdpSocket)> {
    let mut busy = Vec::new();
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && busy.len() < 16 => {
                busy.push(tcp);
            }
            Err(error) => return Err(error),
        }
    }
}

fn files(arguments: &Arguments) -> Result<(), Failure> {
    let directory = &arguments.directory;
    std::fs::create_dir_all(directory.join("redis"))?;
    std::fs::create_dir_all(directory.join("machines"))?;
    let write = |name: &str, text: &str| std::fs::write(directory.join(name), text);

    let [ca, chain, key] = server(&["localhost", "127.0.0.1", &format!("*.{DOMAIN}")])?;
    write("public-ca.pem", &ca)?;
    write("public.pem", &chain)?;
    write("public-key.pem", &key)?;

    let suffix = Uuid::new_v4().simple().to_string();
    // Ask the OS for distinct ports. Dropping each socket immediately lets
    // a subsequent bind to port zero return the same number in this file.
    let redis = TcpListener::bind("127.0.0.1:0")?;
    let consumer = TcpListener::bind("127.0.0.1:0")?;
    let (device, _udp) = device_sockets()?;
    let public = TcpListener::bind("127.0.0.1:0")?;
    let origin = TcpListener::bind("127.0.0.1:0")?;
    let plan = Plan {
        redis_port: redis.local_addr()?.port(),
        namespace: format!("test-http-fleet-{suffix}"),
        incarnation: format!("fleet-{suffix}"),
    };
    let oidc = OidcFixture::new(ISSUER, AUDIENCE)?;
    write(
        "jwks.json",
        &json!({"keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": oidc.key_id,
            "n": URL_SAFE_NO_PAD.encode(oidc.public_modulus()),
            "e": URL_SAFE_NO_PAD.encode(oidc.public_exponent()),
        }]})
        .to_string(),
    )?;
    let token = oidc.issue_with(
        CALLER,
        OidcTokenOptions {
            expires_in: Duration::from_secs(12 * 60 * 60),
            scope: Some("http:invoke".to_owned()),
            ..OidcTokenOptions::default()
        },
    )?;
    let fleet = Fleet {
        consumer_port: consumer.local_addr()?.port(),
        device_port: device.local_addr()?.port(),
        public_port: public.local_addr()?.port(),
        origin_port: origin.local_addr()?.port(),
        token,
    };
    write("fleet.json", &serde_json::to_string(&fleet)?)?;
    write("plan.json", &serde_json::to_string(&plan)?)?;
    let here = directory.display();
    write(
        "redis/redis.conf",
        &format!(
            "bind 127.0.0.1\nport 0\ntls-port {port}\ntls-cert-file {here}/public.pem\n\
             tls-key-file {here}/public-key.pem\ntls-ca-cert-file {here}/public-ca.pem\n\
             tls-auth-clients no\ntls-protocols \"TLSv1.3\"\nappendonly yes\n\
             appendfsync always\nno-appendfsync-on-rewrite no\nmaxmemory-policy noeviction\n\
             save \"\"\ndir {here}/redis\n",
            port = plan.redis_port,
        ),
    )?;
    let settings: String = arguments.get("settings", String::new())?;
    // With a name for devices the listener has to answer at any address.
    let device_ip = match arguments.get("device-host", String::new())?.as_str() {
        "" => "127.0.0.1",
        _ => "0.0.0.0",
    };
    write(
        "relay.toml",
        &format!(
            r#"{settings}
consumer_bind = "127.0.0.1:{consumer}"
device_bind = "{device_ip}:{device}"
device_masque = true
oidc_issuer = "{ISSUER}"
oidc_audience = ["{AUDIENCE}"]
oidc_jwks_path = "{here}/jwks.json"
redis_url = "rediss://localhost:{redis}/0"
redis_tls_root_ca_path = "{here}/public-ca.pem"
redis_namespace = "{namespace}"
deployment_incarnation = "{incarnation}"
redis_restart_continuity_seconds = 5
node_id = "relay-fleet"
device_tls_cert_chain = "{here}/device-server.pem"
device_tls_private_key = "{here}/device-server-key.pem"
device_tls_client_ca = "{here}/device-ca.pem"
consumer_tls_cert_chain = "{here}/public.pem"
consumer_tls_private_key = "{here}/public-key.pem"
[http_forward]
profiles = ["http-proxy-v1"]
[public]
domain = "{DOMAIN}"
bind = "127.0.0.1:{public}"
public_port = {public}
tls_cert_chain = "{here}/public.pem"
tls_private_key = "{here}/public-key.pem"
state_dir = "{here}/state"
"#,
            consumer = fleet.consumer_port,
            device = fleet.device_port,
            public = fleet.public_port,
            redis = plan.redis_port,
            namespace = plan.namespace,
            incarnation = plan.incarnation,
        ),
    )?;
    Ok(())
}

fn at(time: time::OffsetDateTime) -> Result<DateTime<Utc>, Failure> {
    DateTime::from_timestamp(time.unix_timestamp(), 0).ok_or_else(|| "a time".into())
}

/// Keep each worker's full credentials out of the caller's hot path.
/// Both manifests have the same order, including prefix and partial runs.
struct Manifest {
    credentials: BufWriter<std::fs::File>,
    targets: BufWriter<std::fs::File>,
}

impl Manifest {
    fn create(directory: &Path, kind: Kind) -> Result<Self, Failure> {
        let open = |name| std::fs::File::create(directory.join(name)).map(BufWriter::new);
        Ok(Self {
            credentials: open(exits_file(kind))?,
            targets: open(targets_file(kind))?,
        })
    }

    fn push(&mut self, exit: &Exit) -> Result<(), Failure> {
        serde_json::to_writer(&mut self.credentials, exit)?;
        self.credentials.write_all(b"\n")?;
        serde_json::to_writer(&mut self.targets, &Target::from(exit))?;
        self.targets.write_all(b"\n")?;
        Ok(())
    }

    fn flush(mut self) -> std::io::Result<()> {
        self.credentials.flush()?;
        self.targets.flush()
    }
}

fn lines(directory: &Path, kind: Kind, exits: &[Exit]) -> Result<(), Failure> {
    let mut output = Manifest::create(directory, kind)?;
    for exit in exits {
        output.push(exit)?;
    }
    Ok(output.flush()?)
}

async fn catalog(arguments: &Arguments, scope: Scope) -> Result<(), Failure> {
    let directory = arguments.directory.clone();
    let plan: Plan = serde_json::from_slice(&std::fs::read(directory.join("plan.json"))?)?;
    if matches!(scope, Scope::Devices) {
        check_private(arguments, &plan)?;
    }
    let ca = std::fs::read(directory.join("public-ca.pem"))?;
    let url = plan.redis_url();
    let tls = || RedisTlsOptions::with_root_cert_pem(ca.clone());

    let tenant_id = Uuid::new_v4();
    let caller = UserRecord {
        user_id: Uuid::new_v4(),
        display_name: "Fleet caller".into(),
    };
    let mut first = RedisCatalog::connect_with_tls(&url, &plan.namespace, tls()).await?;
    first.configure_deployment_incarnation(&plan.incarnation)?;
    first.activate_first_deployment_incarnation().await?;
    first
        .provision_initial_catalog(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "Fleet".into(),
                active: true,
            }],
            identities: vec![PrincipalIdentity {
                issuer: ISSUER.into(),
                subject: CALLER.into(),
                user_id: caller.user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id: caller.user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            users: vec![caller.clone()],
            ..CatalogFixture::default()
        })
        .await?;
    let catalog = RedisCatalog::connect_with_tls_and_deployment_incarnation(
        &url,
        &plan.namespace,
        &plan.incarnation,
        tls(),
    )
    .await?;

    let pki = Arc::new(FixturePki::new()?);
    let mut profile = CertificateProfile {
        validity: Validity::one_day(),
        ..CertificateProfile::server_with_loopback_ip("localhost")
    };
    let device_host: String = arguments.get("device-host", String::new())?;
    if !device_host.is_empty() {
        profile.dns_names.push(device_host);
    }
    let server = pki.issue(profile)?;
    let write = |name: &str, text: &str| std::fs::write(directory.join(name), text);
    write("device-server-ca.pem", &pki.server_ca.certificate_pem)?;
    write("device-ca.pem", &pki.device_ca.certificate_pem)?;
    write(
        "device-server.pem",
        &(server.certificate_pem + &pki.server_ca.certificate_pem),
    )?;
    write("device-server-key.pem", &server.private_key_pem)?;

    for kind in [Kind::WebSocket, Kind::MasqueH2, Kind::Masque] {
        let count = arguments.get(kind.name(), 0)?;
        let mut output = Manifest::create(&directory, kind)?;
        own(
            &catalog,
            &pki,
            (tenant_id, caller.user_id),
            count,
            &mut output,
        )
        .await?;
        output.flush()?;
        eprintln!("prepared {count} {}", kind.name());
    }

    if matches!(scope, Scope::Devices) {
        // Adding the public tenant can perform provider discovery, even with
        // zero T3 exits. Keep a complete, empty manifest for fleet readers.
        lines(&directory, Kind::T3, &[])?;
        eprintln!("prepared 0 t3");
        return Ok(());
    }
    let config = serve_file(&directory)?.config;
    let table = config.public.clone().ok_or("no [public] table")?;
    State::create(&table.state_dir).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(directory.join("state/secrets"))?;
    let state = State::load(&table.state_dir).map_err(|error| error.to_string())?;
    let store = Store::connect(
        &url,
        &plan.namespace,
        StoreTls {
            root_cert_pem: Some(ca.clone()),
            client_identity_pem: None,
        },
    )
    .await
    .map_err(|error| error.to_string())?;
    let operator = Operator::new(
        table.clone(),
        store.clone(),
        catalog.clone(),
        public::adapters(),
    );
    operator
        .add(&format!(
            "label = \"{TENANT}\"\nname = \"Fleet\"\nmax_tunnels_per_user = 64\n\
             [provider]\nissuer = \"{PEOPLE}\"\nclient_id = \"fleet\"\n[access]\nany_user = true\n\
             [adapter]\nkind = \"t3-connect\"\nweb_origins = [\"https://app.example.test\"]\n"
        ))
        .await?;
    let count: usize = arguments.get(Kind::T3.name(), 0)?;
    let exits = machines(&catalog, &store, &state, &table, count, arguments).await?;
    lines(&directory, Kind::T3, &exits)?;
    eprintln!("prepared {} t3", exits.len());
    Ok(())
}

/// Exits with certificates, sixteen of a person, which the caller may use.
async fn own(
    catalog: &RedisCatalog,
    pki: &Arc<FixturePki>,
    (tenant_id, caller): (Uuid, Uuid),
    count: usize,
    output: &mut Manifest,
) -> Result<(), Failure> {
    let mut left = count;
    while left > 0 {
        let page = left.min(DEVICES_PER_OWNER);
        left -= page;
        let owner = Uuid::new_v4();
        let issued: Vec<_> = stream::iter(0..page)
            .map(|_| {
                let pki = pki.clone();
                async move {
                    let device = Uuid::new_v4();
                    let material = tokio::task::spawn_blocking(move || {
                        pki.issue(CertificateProfile {
                            validity: Validity::one_day(),
                            ..CertificateProfile::device(tenant_id, device)
                        })
                    })
                    .await??;
                    Ok::<_, Failure>((device, material))
                }
            })
            .buffered(page)
            .try_collect()
            .await?;
        let mut rows = Vec::with_capacity(page);
        for (device_id, material) in issued {
            let service_id = Uuid::new_v4();
            rows.push((
                FixtureDevice {
                    tenant_id,
                    device_id,
                    owner_user_id: owner,
                    display_name: "Fleet exit".into(),
                    active: true,
                    last_seen_at: None,
                },
                CredentialRecord {
                    tenant_id,
                    device_id,
                    credential_id: Uuid::new_v4(),
                    spki_fingerprint: material.spki_fingerprint_sha256()?,
                    serial: None,
                    not_before: at(material.not_before)?,
                    expires_at: at(material.not_after)?,
                    revoked_at: None,
                    active: true,
                },
                ServiceSpec {
                    tenant_id,
                    device_id,
                    service_id,
                    service_type: HTTP_FORWARD_SERVICE_TYPE.into(),
                    display_name: "Fleet proxy".into(),
                    capabilities: json!({
                        "operations": [HTTP_FORWARD_OPERATION],
                        "http_forward_profile": "http-proxy-v1",
                    }),
                    version: 1,
                    active: true,
                },
                GrantSpec {
                    tenant_id,
                    principal_id: caller,
                    device_id,
                    service_id,
                    permissions: PermissionSet {
                        operations: BTreeSet::from([HTTP_FORWARD_OPERATION.to_owned()]),
                    },
                    constraints: json!({}),
                    expires_at: None,
                    active: true,
                },
            ));
            output.push(&Exit::Own {
                device: device_id,
                service: service_id,
                certificate: material.certificate_pem + &pki.device_ca.certificate_pem,
                key: material.private_key_pem,
            })?;
        }
        catalog
            .add_fleet_fixture_page(
                &UserRecord {
                    user_id: owner,
                    display_name: "Fleet owner".into(),
                },
                &PrincipalIdentity {
                    issuer: "urn:relay-fleet".into(),
                    subject: owner.to_string(),
                    user_id: owner,
                },
                &MembershipRecord {
                    tenant_id,
                    user_id: owner,
                    role: MembershipRole::Member,
                    active: true,
                },
                &rows,
            )
            .await?;
    }
    Ok(())
}

/// Addresses for T3 Code, as linking a machine makes them, and what its
/// connector joins with.
async fn machines(
    catalog: &RedisCatalog,
    store: &Store,
    state: &State,
    table: &tunnel_public::ServiceConfig,
    count: usize,
    arguments: &Arguments,
) -> Result<Vec<Exit>, Failure> {
    let origin_port = arguments.fleet()?.origin_port;
    let directory = store.directory().await.map_err(|error| error.to_string())?;
    let tenant = directory.tenants.get(TENANT).ok_or("no tenant")?.id;
    let keys = state
        .tenant(tenant, 1, None)
        .map_err(|error| error.to_string())?;
    let mut exits = Vec::with_capacity(count);
    let people = store.of_tenant(tenant);
    for index in 0..count {
        let account = format!("person-{}", index / MACHINES_PER_PERSON);
        if index % MACHINES_PER_PERSON == 0 {
            let person = Person {
                issuer: PEOPLE.into(),
                subject: account.clone(),
                verified: Vec::new(),
                unverified: None,
                email: None,
                name: None,
                picture: None,
                seen_at: Utc::now().timestamp(),
                signed_out_at: 0,
            };
            people
                .save(&account, &person, None)
                .await
                .map_err(|error| error.to_string())?;
        }
        let address = PublicAddress {
            tenant_id: tenant,
            device_id: Uuid::new_v4(),
            name: format!("m{index}"),
            account,
            origin_host: "127.0.0.1".into(),
            origin_port,
            access: AddressAccess::Service,
            hold: String::new(),
            generation: 1,
        };
        let added = catalog.add_public_address(&address, 64).await?;
        if added != tunnel_catalog::AddressAddition::Added {
            return Err(format!("{}: {added:?}", address.name).into());
        }
        let token = ConnectorToken {
            server: table.origin(TENANT),
            tunnel_id: address.device_id,
            secret: keys.connector_secret(address.device_id),
        };
        exits.push(Exit::T3 {
            name: address.name,
            token: token.encode(),
        });
    }
    Ok(exits)
}

#[cfg(test)]
mod private_tests {
    use super::*;

    #[test]
    fn device_reserves_the_same_port_for_tcp_and_udp() -> Result<(), Failure> {
        let (tcp, udp) = device_sockets()?;
        assert_eq!(tcp.local_addr()?, udp.local_addr()?);
        assert!(tcp.local_addr()?.ip().is_loopback());
        Ok(())
    }

    #[test]
    fn workers_read_only_the_requested_manifest_slice() -> Result<(), Failure> {
        let temp = tempfile::tempdir()?;
        let arguments = Arguments {
            directory: temp.path().to_owned(),
            values: Default::default(),
        };
        let rows = ["first", "second"].map(|name| Exit::T3 {
            name: name.into(),
            token: "synthetic".repeat(4096),
        });
        lines(temp.path(), Kind::T3, &rows)?;
        let targets = std::fs::read_to_string(temp.path().join(targets_file(Kind::T3)))?;
        assert!(targets.contains("second"));
        assert!(!targets.contains("synthetic"));
        let path = temp.path().join(exits_file(Kind::T3));
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)?
            .write_all(b"invalid row\n")?;
        let mut slice = arguments.exits(Kind::T3, 1, 1)?;
        assert!(
            matches!(slice.next().transpose()?, Some(Exit::T3 { name, .. }) if name == "second")
        );
        assert!(slice.next().is_none());
        assert!(matches!(
            arguments.exits(Kind::T3, 2, 1)?.next(),
            Some(Err(_))
        ));
        assert!(arguments.exits(Kind::T3, 4, 1).is_err());
        Ok(())
    }

    #[test]
    fn device_only_preparation_rejects_a_public_listener_or_t3_exits() -> Result<(), Failure> {
        let temp = tempfile::tempdir()?;
        let mut arguments = Arguments {
            directory: temp.path().to_owned(),
            values: Default::default(),
        };
        files(&arguments)?;
        let plan: Plan = serde_json::from_slice(&std::fs::read(temp.path().join("plan.json"))?)?;
        let fleet = arguments.fleet()?;
        let ports = [
            plan.redis_port,
            fleet.consumer_port,
            fleet.device_port,
            fleet.public_port,
            fleet.origin_port,
        ];
        assert!(!ports.contains(&0));
        assert_eq!(BTreeSet::from(ports).len(), ports.len());
        let path = temp.path().join("relay.toml");
        assert_eq!(
            check_private(&arguments, &plan).unwrap_err().to_string(),
            "private-catalog requires a config without [public]"
        );
        let full = std::fs::read_to_string(&path)?;
        let (private, _) = full
            .split_once("\n[public]\n")
            .expect("fixture has public settings");
        std::fs::write(&path, private)?;
        check_private(&arguments, &plan)?;
        let other_port = if plan.redis_port == 6379 { 6380 } else { 6379 };
        for (key, value, replacement) in [
            (
                "redis_url",
                plan.redis_url(),
                format!("rediss://localhost:{other_port}/0"),
            ),
            (
                "redis_namespace",
                plan.namespace.clone(),
                "other-fleet".into(),
            ),
            (
                "deployment_incarnation",
                plan.incarnation.clone(),
                "other-plan".into(),
            ),
        ] {
            let changed = private.replace(
                &format!(r#"{key} = "{value}""#),
                &format!(r#"{key} = "{replacement}""#),
            );
            assert_ne!(changed, private);
            std::fs::write(&path, changed)?;
            assert_eq!(
                check_private(&arguments, &plan).unwrap_err().to_string(),
                "private-catalog Redis settings disagree with plan.json",
                "{key}"
            );
        }
        std::fs::write(&path, private)?;
        for kind in [Kind::WebSocket, Kind::MasqueH2, Kind::Masque] {
            arguments.values.insert(kind.name().into(), "many".into());
            assert!(check_private(&arguments, &plan).is_err(), "{}", kind.name());
            arguments.values.remove(kind.name());
        }
        for count in ["0", "1", "-1", "many"] {
            arguments.values.insert("t3".into(), count.into());
            assert_eq!(check_private(&arguments, &plan).is_ok(), count == "0");
        }
        Ok(())
    }
}
